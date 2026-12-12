package bayern.kickner.kovexy.web

import bayern.kickner.kovexy.i18n.t
import bayern.kickner.kovexy.Kovexy
import bayern.kickner.kovexy.config.HeaderAction
import bayern.kickner.kovexy.config.HeaderRule
import bayern.kickner.kovexy.config.DomainConfig
import bayern.kickner.kovexy.config.Target
import io.ktor.http.HttpStatusCode
import io.ktor.http.Parameters
import io.ktor.server.application.ApplicationCall
import bayern.kickner.kovexy.receiveForm
import io.ktor.server.response.respondRedirect
import io.ktor.server.routing.Route
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import kotlinx.html.FormMethod
import kotlinx.html.a
import kotlinx.html.div
import kotlinx.html.fieldSet
import kotlinx.html.form
import kotlinx.html.legend
import kotlinx.html.p
import kotlinx.html.table
import kotlinx.html.tbody
import kotlinx.html.td
import kotlinx.html.th
import kotlinx.html.thead
import kotlinx.html.tr

/** The response headers of the "Security headers" template. */
val SECURITY_HEADER_TEMPLATE = listOf(
    HeaderRule(HeaderAction.SET, "Strict-Transport-Security", "max-age=31536000"),
    HeaderRule(HeaderAction.SET, "X-Content-Type-Options", "nosniff"),
    HeaderRule(HeaderAction.SET, "Referrer-Policy", "strict-origin-when-cross-origin"),
)

/** Header rules as text, one per line: `set Name: value`, `add Name: value` or `remove Name`. */
fun headerRulesToText(rules: List<HeaderRule>): String = rules.joinToString("\n") { rule ->
    when (rule.action) {
        HeaderAction.SET -> "set ${rule.name}: ${rule.value}"
        HeaderAction.ADD -> "add ${rule.name}: ${rule.value}"
        HeaderAction.REMOVE -> "remove ${rule.name}"
    }
}

/**
 * Parses header rules from text, see [headerRulesToText].
 *
 * @return the rules, or the problems of every line that cannot be read.
 */
fun parseHeaderRules(field: String, text: String): Pair<List<HeaderRule>, List<String>> {
    val rules = mutableListOf<HeaderRule>()
    val problems = mutableListOf<String>()
    text.lines().map { it.trim() }.filter { it.isNotEmpty() }.forEach { line ->
        val action = line.substringBefore(' ').lowercase()
        val rest = line.substringAfter(' ', "").trim()
        when (action) {
            "set", "add" -> {
                if (':' !in rest) problems += "$field: \"$line\" needs the form \"$action Name: value\""
                else rules += HeaderRule(if (action == "set") HeaderAction.SET else HeaderAction.ADD, rest.substringBefore(':').trim(), rest.substringAfter(':').trim())
            }

            "remove" -> rules += HeaderRule(HeaderAction.REMOVE, rest)
            else -> problems += "$field: \"$line\" must start with set, add or remove"
        }
    }
    return rules to problems
}

/** Domains with their target. */
fun Route.domainRoutes(kovexy: Kovexy) {
    get("/domains") {
        val config = kovexy.config
        call.page("Domains", call.session, Nav.DOMAINS) {
            pageHeader("Domains", "Domains with their names and targets. Every change applies at once.") {
                linkButton("/domains/new", "Add domain", "primary", icon = Icon.ADD)
            }
            card {
                if (config.domains.isEmpty()) p("muted") { +t("No domains yet. Add one to forward a name to a backend.") }
                else div("table-wrap") {
                    table("stack-mobile") {
                        thead { tr { th { +t("Domain") }; th { +t("Target") }; th { +t("State") }; th { } } }
                        tbody {
                            config.domains.forEachIndexed { i, domain ->
                                tr {
                                    td { attributes["data-label"] = t("Domain"); a(href = "/domains/$i") { +domain.name } }
                                    td { attributes["data-label"] = t("Target"); +targetLabel(domain) }
                                    td { attributes["data-label"] = t("State"); if (domain.enabled) pill("ok", "enabled") else pill("", "disabled") }
                                    td("actions") { linkButton("/domains/$i", "Edit", "sm", icon = Icon.EDIT) }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    get("/domains/new") {
        val backend = kovexy.config.backends.firstOrNull()?.name
        call.domainForm(kovexy, null, DomainForm.of(DomainConfig(name = "", target = backend?.let { Target.Backend(it) })), emptyList())
    }

    get("/domains/{i}") {
        val i = call.domainIndex(kovexy) ?: return@get
        call.domainForm(kovexy, i, DomainForm.of(kovexy.config.domains[i]), emptyList())
    }

    post("/domains/{i}") {
        val isNew = call.parameters["i"] == "new"
        val i = if (isNew) null else call.domainIndex(kovexy) ?: return@post
        val params = call.receiveForm()
        var form = DomainForm.of(params)
        if (params["action"] == "security-headers") {
            val existing = parseHeaderRules("", form.responseHeaders).first
            val added = SECURITY_HEADER_TEMPLATE.filter { rule -> existing.none { it.name.equals(rule.name, ignoreCase = true) } }
            form = form.copy(responseHeaders = headerRulesToText(existing + added))
            return@post call.domainForm(kovexy, i, form, emptyList(), params["version"])
        }
        val (domain, parseProblems) = form.toDomain()
        val problems = parseProblems.ifEmpty {
            call.saveConfig(params["version"]) { c -> c.copy(domains = c.domains.toMutableList().also { if (i == null) it += domain else it[i] = domain }) }
        }
        if (problems == null) return@post call.respondRedirect("/domains/${i ?: (kovexy.config.domains.size - 1)}?done=domain-saved")
        call.domainForm(kovexy, i, form, problems, params["version"])
    }

    post("/domains/{i}/delete") {
        val i = call.domainIndex(kovexy) ?: return@post
        val params = call.receiveForm()
        val problems = call.saveConfig(params["version"]) { c -> c.copy(domains = c.domains.filterIndexed { index, _ -> index != i }) }
        if (problems == null) return@post call.respondRedirect("/domains?done=domain-deleted")
        // Not the form of domain i: after a conflict that index may already belong to another site
        call.errorPage(HttpStatusCode.Conflict, "Not deleted", problems.joinToString(" "))
    }
}

/** A short description of the target of [domain] for lists. */
fun targetLabel(domain: DomainConfig): String = when (val target = domain.target) {
    is Target.Backend -> t("backend {0}", target.backend)
    is Target.Static -> t("files {0}", target.root)
    is Target.Redirect -> "${target.status} ${target.url}"
    null -> if (domain.dyndns) t("DynDNS") else t("nothing yet")
}

private suspend fun ApplicationCall.domainIndex(kovexy: Kovexy): Int? {
    val i = parameters["i"]?.toIntOrNull()
    if (i == null || i !in kovexy.config.domains.indices) {
        errorPage(HttpStatusCode.NotFound, "Domain not found", "This domain does not exist (any more).")
        return null
    }
    return i
}

/** The fields of the domain form as text, so a rejected form shows exactly what was typed. */
private data class DomainForm(
    val name: String,
    val enabled: Boolean,
    val accessLog: Boolean,
    val dyndns: Boolean,
    val access: String,
    val targetType: String,
    val backend: String,
    val root: String,
    val directoryListing: Boolean,
    val url: String,
    val redirectStatus: String,
    val keepPath: Boolean,
    val requestHeaders: String,
    val responseHeaders: String,
) {
    fun toDomain(): Pair<DomainConfig, List<String>> {
        val problems = mutableListOf<String>()
        val target = when (targetType) {
            "backend" -> Target.Backend(backend)
            "static" -> Target.Static(root.trim(), directoryListing)
            "redirect" -> Target.Redirect(url.trim(), redirectStatus.toIntOrNull() ?: 307, keepPath)
            else -> null
        }
        // The target is refused, not dropped, the admin picked it and gets told why it cannot be used
        if (dyndns && target != null) problems += "A domain used for DynDNS has no target, set \"Target\" to \"Nothing yet\""
        val (requestRules, requestProblems) = parseHeaderRules("Request headers", requestHeaders)
        val (responseRules, responseProblems) = parseHeaderRules("Response headers", responseHeaders)
        problems += requestProblems + responseProblems
        val domain = DomainConfig(
            name = name.trim().lowercase(),
            target = target,
            access = access.ifEmpty { null },
            requestHeaders = requestRules,
            responseHeaders = responseRules,
            enabled = enabled,
            accessLog = accessLog,
            dyndns = dyndns,
        )
        return domain to problems
    }

    companion object {
        fun of(domain: DomainConfig): DomainForm {
            val target = domain.target
            return DomainForm(
                name = domain.name,
                enabled = domain.enabled,
                accessLog = domain.accessLog,
                dyndns = domain.dyndns,
                access = domain.access.orEmpty(),
                targetType = when (target) {
                    is Target.Backend -> "backend"
                    is Target.Static -> "static"
                    is Target.Redirect -> "redirect"
                    null -> "none"
                },
                backend = (target as? Target.Backend)?.backend.orEmpty(),
                root = (target as? Target.Static)?.root.orEmpty(),
                directoryListing = (target as? Target.Static)?.directoryListing == true,
                url = (target as? Target.Redirect)?.url.orEmpty(),
                redirectStatus = ((target as? Target.Redirect)?.status ?: 307).toString(),
                keepPath = (target as? Target.Redirect)?.keepPath ?: true,
                requestHeaders = headerRulesToText(domain.requestHeaders),
                responseHeaders = headerRulesToText(domain.responseHeaders),
            )
        }

        fun of(params: Parameters) = DomainForm(
            name = params["name"].orEmpty(),
            enabled = params["enabled"] != null,
            accessLog = params["accessLog"] != null,
            dyndns = params["dyndns"] != null,
            access = params["access"].orEmpty(),
            targetType = params["targetType"].orEmpty(),
            backend = params["backend"].orEmpty(),
            root = params["root"].orEmpty(),
            directoryListing = params["directoryListing"] != null,
            url = params["url"].orEmpty(),
            redirectStatus = params["redirectStatus"].orEmpty(),
            keepPath = params["keepPath"] != null,
            requestHeaders = params["requestHeaders"].orEmpty(),
            responseHeaders = params["responseHeaders"].orEmpty(),
        )
    }
}

private suspend fun ApplicationCall.domainForm(kovexy: Kovexy, index: Int?, form: DomainForm, problems: List<String>, posted: String? = null) {
    val version = posted ?: kovexy.configStore.current.version
    val title = if (index == null) "Add domain" else form.name
    page(title, session, Nav.DOMAINS, status = if (problems.isEmpty()) HttpStatusCode.OK else HttpStatusCode.BadRequest) {
        pageHeader(title, "The domain gets its own certificate. Plain HTTP on port 80 is always redirected to HTTPS.") {
            linkButton("/domains", "All domains", "ghost")
        }
        if (problems.isNotEmpty()) problems("Not saved:", problems)
        card {
            form(action = "/domains/${index ?: "new"}", method = FormMethod.post, classes = "form") {
                versionField(version)
                textField("Domain name", "name", form.name, hint = t("Exact name like example.com or app.example.com. No wildcards."), help = "domain.name")
                checkField("Enabled", "enabled", form.enabled, help = "domain.enabled")
                checkField("Write requests to the access log", "accessLog", form.accessLog)
                checkField("Use for DynDNS", "dyndns", form.dyndns, hint = "answers only /nic/update, no target", help = "domain.dyndns")
                selectField("Access profile", "access", form.access, listOf("" to "No access profile") + kovexy.config.accessProfiles.map { it.name to it.name })
                selectField("Target", "targetType", form.targetType, listOf("backend" to "Backend", "static" to "Static files", "redirect" to "Redirect", "none" to "Nothing yet, every request gets a 404"))
                fieldSet("target-fields target-backend") {
                    legend { +t("Backend") }
                    selectField("Backend", "backend", form.backend, kovexy.config.backends.map { it.name to it.name }.ifEmpty { listOf("" to "No backends yet") })
                }
                fieldSet("target-fields target-static") {
                    legend { +t("Static files") }
                    textField("Directory", "root", form.root, hint = t("Absolute, or relative to the data directory."), required = false)
                    checkField("List directories without index file", "directoryListing", form.directoryListing, "off is safer")
                }
                fieldSet("target-fields target-redirect") {
                    legend { +t("Redirect") }
                    textField("Target URL", "url", form.url, placeholder = "https://example.com", required = false, help = "redirectUrl")
                    selectField("Status", "redirectStatus", form.redirectStatus, listOf("307" to "307 temporary", "301" to "301 permanent"))
                    checkField("Keep the path and query", "keepPath", form.keepPath, "/page?x=1 goes to <url>/page?x=1")
                }
                val headerCount = form.requestHeaders.lines().count { it.isNotBlank() } + form.responseHeaders.lines().count { it.isNotBlank() }
                fold("Headers", if (headerCount == 0) "none" else t("{0} rules", headerCount), open = headerCount > 0 || problems.isNotEmpty()) {
                    textAreaField("Request headers to the backend", "requestHeaders", form.requestHeaders, rows = 3, hint = t("One per line: set Name: value, add Name: value, remove Name"), editor = ListEditor.HEADER_RULES)
                    textAreaField("Response headers to the visitor", "responseHeaders", form.responseHeaders, rows = 4, hint = t("Same format. Remove only works for backend answers."), editor = ListEditor.HEADER_RULES)
                }
                div("btn-row sticky-save") {
                    submit(if (index == null) "Add domain" else "Save domain", name = "action", value = "save", icon = if (index == null) Icon.ADD else null)
                    submit("Add security headers", "", name = "action", value = "security-headers", icon = Icon.ADD)
                }
            }
        }
        if (index != null) card("Delete domain", "danger gap-top") {
            p("muted") { +t("The certificates stay on disk but are not renewed any more.") }
            postButton("/domains/$index/delete", "Delete domain", "danger", confirm = t("Delete this domain?"), hidden = mapOf("version" to version), icon = Icon.DELETE)
        }
    }
}
