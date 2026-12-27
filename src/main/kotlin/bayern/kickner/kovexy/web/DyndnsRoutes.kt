package bayern.kickner.kovexy.web

import bayern.kickner.kovexy.Kovexy
import bayern.kickner.kovexy.config.DyndnsClient
import bayern.kickner.kovexy.config.DyndnsRequest
import bayern.kickner.kovexy.config.KovexyConfig
import bayern.kickner.kovexy.config.RequestMethod
import bayern.kickner.kovexy.config.TOKEN_PLACEHOLDER
import bayern.kickner.kovexy.config.uses
import bayern.kickner.kovexy.dyndns.FilledRequest
import bayern.kickner.kovexy.dyndns.RequestState
import bayern.kickner.kovexy.dyndns.RequestStatus
import bayern.kickner.kovexy.dyndns.previewRequest
import bayern.kickner.kovexy.formatTimestamp
import bayern.kickner.kovexy.i18n.t
import bayern.kickner.kovexy.secureRandom
import bayern.kickner.kovexy.sha256Hex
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
import kotlinx.html.h2
import kotlinx.html.h3
import kotlinx.html.id
import kotlinx.html.input
import kotlinx.html.label
import kotlinx.html.legend
import kotlinx.html.p
import kotlinx.html.pre
import kotlinx.html.span
import kotlinx.html.table
import kotlinx.html.tbody
import kotlinx.html.td
import kotlinx.html.th
import kotlinx.html.thead
import kotlinx.html.tr
import java.net.URI
import java.util.HexFormat

/** A new password for a DynDNS client: 24 random bytes as hex, shown once and kept only as SHA-256. */
private fun newDyndnsPassword(): String = HexFormat.of().formatHex(ByteArray(24).also(secureRandom::nextBytes))

/** DynDNS clients: routers and other dyndns2 clients whose reported IP goes on the allow list of their access profiles. */
fun Route.dyndnsRoutes(kovexy: Kovexy) {
    get("/dyndns") {
        val config = kovexy.config
        val hosts = config.domains.filter { it.dyndns && it.enabled }.map { it.name }
        call.page("DynDNS", call.session, Nav.DYNDNS) {
            pageHeader("DynDNS", "Routers report their current IP, Kovexy adds it to the allow list of the access profiles you pick.") {
                linkButton("/dyndns/new", "Add client", "primary", icon = Icon.ADD)
            }
            if (hosts.isEmpty()) notice("warn", "No domain is used for DynDNS yet. Tick \"Use for DynDNS\" on a domain, clients report to it.")
            else p("muted") { +t("Clients report to {0}.", hosts.joinToString(", ")) }
            card {
                if (config.dyndnsClients.isEmpty()) p("muted") { +t("No clients yet.") }
                else div("table-wrap") {
                    table("stack-mobile") {
                        thead { tr { th { +t("Client") }; th { +t("Access profiles") }; th { +t("Reported addresses") }; th { +t("Last update") }; th { +t("Request") }; th { } } }
                        tbody {
                            config.dyndnsClients.forEach { client ->
                                val report = kovexy.dyndns.lastReport(client.name)
                                tr {
                                    td { attributes["data-label"] = t("Client"); a(href = "/dyndns/${urlPart(client.name)}") { +client.name } }
                                    td { attributes["data-label"] = t("Access profiles"); +client.profiles.joinToString(", ") }
                                    td {
                                        attributes["data-label"] = t("Reported addresses")
                                        val shown = listOfNotNull(report?.ipv4?.removeSuffix("/32"), report?.ipv6?.removeSuffix("/128"))
                                        if (shown.isEmpty()) +t("none yet") else +shown.joinToString(", ")
                                    }
                                    td { attributes["data-label"] = t("Last update"); +(report?.updated?.let(::formatTimestamp) ?: t("never")) }
                                    td { attributes["data-label"] = t("Request"); if (client.request == null) +t("none") else requestPill(kovexy.dyndns.requestState(client.name)) }
                                    td("actions") { linkButton("/dyndns/${urlPart(client.name)}", "Edit", "sm", icon = Icon.EDIT) }
                                }
                            }
                        }
                    }
                }
            }
            card("Good to know", "gap-top") {
                p("muted") { +t("A profile with DynDNS clients lets nobody in by IP until one of them has reported, its countries and local addresses still count.") }
                p("muted") { +t("Use every login on one device only. A second device with the same login overwrites the addresses of the first.") }
                p("muted") { +t("Do not give the access profile of the DynDNS domain an allow list or a client. The routers could not report any more.") }
            }
        }
    }

    get("/dyndns/new") { call.clientForm(kovexy, null, DyndnsClient("", "", emptyList()), emptyList(), null) }

    post("/dyndns/new") {
        val params = call.receiveForm()
        val password = newDyndnsPassword()
        val client = DyndnsClient(params["name"].orEmpty().trim(), sha256Hex(password), profilesFrom(params, kovexy))
        val problems = call.saveConfig(params["version"]) { it.copy(dyndnsClients = it.dyndnsClients + client) }
        if (problems == null) return@post call.passwordPage(kovexy, client.name, password)
        call.clientForm(kovexy, null, client, problems, params["version"])
    }

    get("/dyndns/{name}") {
        val client = call.client(kovexy) ?: return@get
        call.clientForm(kovexy, client.name, client, emptyList(), null)
    }

    post("/dyndns/{name}") {
        val client = call.client(kovexy) ?: return@post
        val params = call.receiveForm()
        val changed = client.copy(profiles = profilesFrom(params, kovexy))
        val problems = call.saveConfig(params["version"]) { c -> c.copy(dyndnsClients = c.dyndnsClients.map { if (it.name == client.name) changed else it }) }
        if (problems == null) return@post call.respondRedirect("/dyndns?done=dyndns-saved")
        call.clientForm(kovexy, client.name, changed, problems, params["version"])
    }

    post("/dyndns/{name}/password") {
        val client = call.client(kovexy) ?: return@post
        val params = call.receiveForm()
        val password = newDyndnsPassword()
        val problems = call.saveConfig(params["version"]) { c -> c.copy(dyndnsClients = c.dyndnsClients.map { if (it.name == client.name) it.copy(passwordHash = sha256Hex(password)) else it }) }
        if (problems == null) return@post call.passwordPage(kovexy, client.name, password)
        call.errorPage(HttpStatusCode.BadRequest, "Not changed", problems.joinToString(" "))
    }

    post("/dyndns/{name}/delete") {
        val client = call.client(kovexy) ?: return@post
        val params = call.receiveForm()
        val problems = call.saveConfig(params["version"]) { c -> c.copy(dyndnsClients = c.dyndnsClients.filter { it.name != client.name }) }
        if (problems == null) return@post call.respondRedirect("/dyndns?done=dyndns-deleted")
        call.errorPage(HttpStatusCode.BadRequest, "Not deleted", problems.joinToString(" "))
    }

    post("/dyndns/{name}/request") {
        val client = call.client(kovexy) ?: return@post
        val params = call.receiveForm()
        val (request, parseProblems) = requestFromForm(params, client.request)
        val problems = parseProblems.ifEmpty { call.saveConfig(params["version"]) { it.withRequest(client.name, request) } }
        if (problems == null) return@post call.respondRedirect("/dyndns/${urlPart(client.name)}?done=request-saved")
        // The typed token does not go back to the browser
        val again = if (params["token"].isNullOrEmpty()) emptyList() else listOf(t("Enter the token again, it is never sent back to this page."))
        call.clientForm(kovexy, client.name, client, problems + again, params["version"], request)
    }

    post("/dyndns/{name}/request/send") {
        val client = call.client(kovexy) ?: return@post
        val delivered = kovexy.dyndnsRequests.sendNow(client.name)?.status == RequestStatus.DELIVERED
        call.respondRedirect("/dyndns/${urlPart(client.name)}" + if (delivered) "?done=request-sent" else "#request")
    }

    post("/dyndns/{name}/request/delete") {
        val client = call.client(kovexy) ?: return@post
        val params = call.receiveForm()
        val problems = call.saveConfig(params["version"]) { it.withRequest(client.name, null) }
        if (problems == null) return@post call.respondRedirect("/dyndns/${urlPart(client.name)}?done=request-deleted")
        call.errorPage(HttpStatusCode.BadRequest, "Not deleted", problems.joinToString(" "))
    }
}

private fun KovexyConfig.withRequest(client: String, request: DyndnsRequest?): KovexyConfig =
    copy(dyndnsClients = dyndnsClients.map { if (it.name == client) it.copy(request = request) else it })

/** The request from its form and what is wrong with the form itself. An empty token field keeps the token of [stored]. */
private fun requestFromForm(params: Parameters, stored: DyndnsRequest?): Pair<DyndnsRequest, List<String>> {
    val problems = mutableListOf<String>()
    val method = RequestMethod.entries.firstOrNull { it.name == params["method"] } ?: RequestMethod.POST.also { problems += "Unknown method" }
    val typed = params["token"].orEmpty().trim()
    // The body field is hidden with GET, whatever is left in it
    val body = if (method == RequestMethod.GET) "" else params["body"].orEmpty().replace("\r\n", "\n")
    val request = DyndnsRequest(method, params["url"].orEmpty().trim(), headersFromForm(params["headers"], problems), body, typed)
    val usesToken = request.uses(TOKEN_PLACEHOLDER)
    if (typed.isNotEmpty()) {
        if (usesToken.not()) problems += t("The token is not used. Put {{token}} where it belongs, usually into a header.")
        return request to problems
    }
    if (usesToken.not() || stored == null || stored.token.isEmpty()) return request to problems
    // Else a stolen session could send the token to a server of its own. A broken URL is refused later anyway
    val server = serverOf(request.url)
    if (server != null && server != serverOf(stored.url)) {
        problems += t("The URL leads to another server. Enter the token again.")
        return request to problems
    }
    return request.copy(token = stored.token) to problems
}

/** Scheme, host and port of a request URL, `null` if it is broken. */
private fun serverOf(url: String): String? =
    runCatching { URI(url.replace("{{", "").replace("}}", "")) }.getOrNull()?.takeIf { it.host != null }?.let { "${it.scheme}://${it.host}:${it.port}".lowercase() }

/** The client named in the path, or a 404 page and `null`. */
private suspend fun ApplicationCall.client(kovexy: Kovexy): DyndnsClient? =
    kovexy.config.dyndnsClients.firstOrNull { it.name == parameters["name"] }
        ?: run { errorPage(HttpStatusCode.NotFound, "Client not found", "This DynDNS client does not exist (any more)."); null }

/** The profiles ticked in the form, in the order of the config. */
private fun profilesFrom(params: Parameters, kovexy: Kovexy): List<String> =
    kovexy.config.accessProfiles.map { it.name }.filter { params["profile.$it"] != null }

private suspend fun ApplicationCall.clientForm(kovexy: Kovexy, name: String?, client: DyndnsClient, problems: List<String>, posted: String?, draft: DyndnsRequest? = null) {
    val version = posted ?: kovexy.configStore.current.version
    val title = if (name == null) "Add DynDNS client" else t("DynDNS client {0}", name)
    val action = if (name == null) "/dyndns/new" else "/dyndns/${urlPart(name)}"
    page(title, session, Nav.DYNDNS, status = if (problems.isEmpty()) HttpStatusCode.OK else HttpStatusCode.BadRequest) {
        pageHeader(title) { linkButton("/dyndns", "All clients", "ghost") }
        if (problems.isNotEmpty()) problems("Not saved:", problems)
        if (name != null) {
            val opens = onlyRestrictedBy(kovexy, name)
            if (opens.isNotEmpty()) {
                // Not through notice(), it translates its text itself and this one carries a placeholder
                div("notice warn") {
                    icon(Icon.WARNING_FILLED)
                    span { +t("Without this client everybody gets into {0}. No other client uses it and it has no allow list of its own, so deleting the client or unticking the profile opens it.", opens.joinToString(", ")) }
                }
            }
        }
        card {
            form(action = action, method = FormMethod.post, classes = "form") {
                versionField(version)
                if (name == null) textField("Client name", "name", client.name, hint = t("The user name in the router. Letters, digits, dots, underscores and hyphens."), help = "dyndns.client")
                fieldSet {
                    legend { labelWithHelp("Access profiles", "dyndns.profiles") }
                    val profiles = kovexy.config.accessProfiles
                    if (profiles.isEmpty()) p("muted") { +t("No access profiles yet. Add one under Access first.") }
                    profiles.forEach { profile ->
                        label("check") {
                            checkBoxInput(name = "profile.${profile.name}") { checked = profile.name in client.profiles }
                            span { +profile.name }
                        }
                    }
                }
                div("btn-row") { submit(if (name == null) "Add client" else "Save client", icon = if (name == null) Icon.ADD else null) }
            }
        }
        if (name != null) {
            requestCard(kovexy, client, draft ?: client.request, version)
            card("New password", "gap-top") {
                p("muted") { +t("Replaces the password. The router stops reporting until it has the new one.") }
                postButton("$action/password", "New password", "", confirm = t("Replace the password?"), hidden = mapOf("version" to version))
            }
            card("Delete client", "danger gap-top") {
                postButton("$action/delete", "Delete client", "danger", confirm = t("Delete this client?"), hidden = mapOf("version" to version), icon = Icon.DELETE)
            }
        }
    }
}

/** The request of [client]: its state, the form with [shown] and a preview of the stored one. The token is never on it. */
private fun FlowContent.requestCard(kovexy: Kovexy, client: DyndnsClient, shown: DyndnsRequest?, version: String) = card(classes = "gap-top request") {
    id = "request"
    h2 { +t("Request after an IP change") }
    val action = "/dyndns/${urlPart(client.name)}/request"
    val stored = client.request
    p("muted") { +t("When this client reports a new address, Kovexy sends this request, for example to a DNS provider. It tries up to five times within eight minutes, then the webhook event \"DynDNS request failed\" is sent.") }
    p("muted") { +t("One request per client. Point further names at the updated one with a CNAME record.") }
    val report = kovexy.dyndns.currentReport(client)
    if (stored != null) {
        val state = kovexy.dyndns.requestState(client.name)
        p {
            requestPill(state)
            // Reasons from Kovexy itself are translated, the others come from the network
            if (state != null) +(" " + listOf(formatTimestamp(state.time), if (state.status == RequestStatus.SKIPPED) t(state.detail) else state.detail).filter { it.isNotEmpty() }.joinToString(", "))
        }
        kovexy.dyndnsRequests.lastAnswer(client.name)?.let { answer ->
            p("muted small") { +t("The server answered:") }
            div("code") { pre { +answer } }
        }
    }
    form(action = action, method = FormMethod.post, classes = "form") {
        versionField(version)
        div("grid-2") {
            selectField("Method", "method", (shown?.method ?: RequestMethod.POST).name, RequestMethod.entries.map { it.name to it.name }, help = "request.method")
            textField("URL", "url", shown?.url.orEmpty(), placeholder = "https://api.example.com/dns", help = "request.url")
        }
        textAreaField("Headers", "headers", headerLines(shown?.headers.orEmpty()), rows = 2, help = "request.headers",
            hint = t("One per line, Name: value. Without Content-Type Kovexy sends application/json."), editor = ListEditor.HEADERS)
        div("request-body") {
            textAreaField("Body", "body", shown?.body.orEmpty(), rows = 4, help = "request.body",
                hint = t("Placeholders in URL, headers and body: {{ipv4}}, {{ipv6}} and {{token}}."))
        }
        label("field") {
            span { labelWithHelp("Token", "request.token") }
            input(InputType.password, name = "token") {
                attributes["autocomplete"] = "new-password"
                attributes["aria-label"] = t("Token")
                placeholder = if (stored?.token.isNullOrEmpty()) "" else t("unchanged")
            }
        }
        div("btn-row") { submit("Save request") }
    }
    if (stored != null) {
        h3 { +t("Preview") }
        div("code") { pre { +previewText(previewRequest(stored, report)) } }
        if (report == null) p("muted") { +t("Example addresses. Kovexy sends the request after the first report of this client.") }
        div("btn-row") {
            if (report != null) postButton("$action/send", "Send now", icon = Icon.SEND)
            postButton("$action/delete", "Delete request", "danger", confirm = t("Delete this request?"), hidden = mapOf("version" to version), icon = Icon.DELETE)
        }
    }
}

/** How the request of a client went, `null` before it was sent for the first time. */
private fun FlowContent.requestPill(state: RequestState?) = when (state?.status) {
    null -> pill("", "waiting for a report")
    RequestStatus.DELIVERED -> pill("ok", "delivered")
    RequestStatus.RETRYING -> pill("warn", if (state.detail.isEmpty()) "being sent" else "trying again")
    RequestStatus.FAILED -> pill("error", "failed")
    RequestStatus.SKIPPED -> pill("warn", "not sent")
}

/** [request] the way it goes over the wire, without the headers every client sends. */
private fun previewText(request: FilledRequest): String {
    val type = if (request.body.isEmpty() || request.headers.keys.any { it.equals("Content-Type", ignoreCase = true) }) emptyMap() else mapOf("Content-Type" to "application/json")
    return listOf("${request.method} ${request.url}", headerLines(request.headers + type), request.body.ifEmpty { null }?.let { "\n$it" }).filterNot { it.isNullOrEmpty() }.joinToString("\n")
}

/**
 * The profiles that only the client [name] keeps closed: no other client uses them and they have neither `allowIps`
 * nor `allowCountries` of their own. Without the client they let everybody in.
 */
private fun onlyRestrictedBy(kovexy: Kovexy, name: String): List<String> {
    val config = kovexy.config
    val client = config.dyndnsClients.firstOrNull { it.name == name } ?: return emptyList()
    return config.accessProfiles.filter { profile ->
        profile.name in client.profiles && profile.allowIps.isEmpty() && profile.allowCountries.isEmpty() &&
            config.dyndnsClients.none { it.name != name && profile.name in it.profiles }
    }.map { it.name }
}

/** Shows the password once, together with the settings for the router. */
private suspend fun ApplicationCall.passwordPage(kovexy: Kovexy, name: String, password: String) {
    val host = kovexy.config.domains.firstOrNull { it.dyndns && it.enabled }?.name
    page("DynDNS", session, Nav.DYNDNS) {
        pageHeader(t("DynDNS client {0}", name)) { linkButton("/dyndns", "All clients", "ghost") }
        notice("warn", "This is the only time the password is shown. Copy it into the router now.")
        notice("warn", "Use this login on one device only, add a client for every further device.")
        notice("warn", "Only addresses reported with this password count. Until the router reports with it, this client adds no address to the allow lists.")
        if (host == null) notice("warn", "No domain is used for DynDNS yet. Tick \"Use for DynDNS\" on a domain and use its name below.")
        card("Password") {
            copyBlock(password)
        }
        card("FRITZ!Box", "gap-top") {
            p("muted") { +t("Internet, Permit Access, DynDNS, User-defined. Copy each value into the field of the same name.") }
            // Named like the fields of the FRITZ!Box, so the guide can be followed field by field
            copyField("Update URL", "https://<username>:<pass>@${host ?: "dyndns.example.com"}/nic/update?hostname=<domain>&myip=<ipaddr>,<ip6lanprefix>")
            p("muted small") { +t("Leave <username>, <pass>, <domain>, <ipaddr> and <ip6lanprefix> as they are, the FRITZ!Box fills them in from the fields below and its own addresses.") }
            copyField("Domain name", host ?: "dyndns.example.com")
            copyField("User name", name)
            copyField("Router password", password)
        }
        card("Other clients", "gap-top") {
            p("muted") { +t("ddclient, inadyn, OPNsense and others: protocol dyndns2, HTTPS, path /nic/update.") }
            keyValues("Server" to (host ?: "dyndns.example.com"), "User name" to name)
        }
    }
}

/** A small heading over a value with a copy button, one field of a router form. */
private fun FlowContent.copyField(label: String, value: String) {
    p("copy-label") { +t(label) }
    copyBlock(value)
}
