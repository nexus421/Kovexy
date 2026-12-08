package bayern.kickner.kovexy.web

import bayern.kickner.kovexy.i18n.t
import bayern.kickner.kovexy.Kovexy
import bayern.kickner.kovexy.config.LETS_ENCRYPT_PRODUCTION
import bayern.kickner.kovexy.config.LETS_ENCRYPT_STAGING
import bayern.kickner.kovexy.config.isValidHostName
import bayern.kickner.kovexy.formatTimestamp
import io.ktor.http.HttpStatusCode
import io.ktor.server.application.ApplicationCall
import bayern.kickner.kovexy.receiveForm
import io.ktor.server.response.respondRedirect
import io.ktor.server.routing.Route
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import kotlinx.html.FormMethod
import kotlinx.html.div
import kotlinx.html.form
import kotlinx.html.p
import kotlinx.html.span
import kotlinx.html.table
import kotlinx.html.tbody
import kotlinx.html.td
import kotlinx.html.th
import kotlinx.html.thead
import kotlinx.html.tr

/** Value of the certificate authority select for Let's Encrypt. */
private const val CA_PRODUCTION = "production"

/** Value of the certificate authority select for the test servers of Let's Encrypt. */
private const val CA_STAGING = "staging"

/** Certificates and ACME settings, like Zoraxy's "TLS / SSL certificates" and "ACME Client". */
fun Route.certificateRoutes(kovexy: Kovexy) {
    get("/certificates") { call.certificatePage(kovexy, emptyList(), null) }

    post("/certificates/acme") {
        val params = call.receiveForm()
        val problems = call.saveConfig(params["version"]) {
            val email = params["email"].orEmpty().trim()
            // A CA of its own is set in kovexy.json only, the form keeps it and changes only the mail address
            val acme = if (it.acme.hasOwnCa) it.acme.copy(email = email)
            else it.acme.copy(directory = LETS_ENCRYPT_PRODUCTION, staging = params["ca"] == CA_STAGING, email = email)
            it.copy(acme = acme)
        }
        if (problems == null) return@post call.respondRedirect("/certificates?done=acme-saved")
        call.certificatePage(kovexy, problems, params["version"])
    }

    post("/certificates/renew") {
        val domain = call.receiveForm()["domain"].orEmpty()
        if (isValidHostName(domain).not() || domain !in kovexy.routing.tlsDomains()) {
            return@post call.errorPage(HttpStatusCode.BadRequest, "Unknown domain", "No enabled domain uses this name.")
        }
        kovexy.certificates.renewNow(domain)
        call.respondRedirect("/certificates?done=renew-started")
    }
}

private suspend fun ApplicationCall.certificatePage(kovexy: Kovexy, problems: List<String>, posted: String?) {
    val version = posted ?: kovexy.configStore.current.version
    val acme = kovexy.config.acme
    val now = kovexy.clock()
    val certs = kovexy.certificates.status()
    page("Certificates", session, Nav.CERTIFICATES, status = if (problems.isEmpty()) HttpStatusCode.OK else HttpStatusCode.BadRequest) {
        pageHeader("Certificates", "One certificate per domain, from ACME with the HTTP-01 challenge on port 80. Checked every 10 minutes, renewed in the last third of the lifetime.")
        if (problems.isNotEmpty()) problems("Not saved:", problems)
        card {
            if (certs.isEmpty()) p("muted") { +t("No domain yet.") }
            else div("table-wrap") {
                table("stack-mobile") {
                    thead { tr { th { +t("Domain") }; th { +t("State") }; th { +t("Valid until") }; th { +t("Issuer") }; th { } } }
                    tbody {
                        certs.forEach { cert ->
                            tr {
                                td { attributes["data-label"] = t("Domain"); +cert.domain }
                                td {
                                    attributes["data-label"] = t("State")
                                    if (cert.wanted.not()) pill("", "unused, not renewed") else certificatePill(cert, now)
                                    cert.lastError?.let { p("muted small break") { +it } }
                                    cert.nextAttempt?.let { p("muted small") { +t("Next attempt {0}", formatTimestamp(it)) } }
                                }
                                td("nowrap") { attributes["data-label"] = t("Valid until"); +(cert.notAfter?.let(::formatTimestamp) ?: "-") }
                                td { attributes["data-label"] = t("Issuer"); span("small break") { +(cert.issuer ?: "-") } }
                                td("actions") {
                                    if (cert.wanted) postButton("/certificates/renew", "Renew now", "sm", hidden = mapOf("domain" to cert.domain), icon = Icon.REFRESH)
                                }
                            }
                        }
                    }
                }
            }
        }
        card("ACME", "gap-top") {
            p("muted") {
                +t("Using ACME means agreeing to the terms of service of the CA, for Let's Encrypt at letsencrypt.org/repository. ")
                +t("Port 80 must be reachable from the internet for the domains.")
            }
            form(action = "/certificates/acme", method = FormMethod.post, classes = "form") {
                versionField(version)
                if (acme.hasOwnCa) notice("info", t("kovexy.json sets its own ACME CA: {0}. Remove acme.directory there to choose Let's Encrypt here again.", acme.effectiveDirectory))
                else selectField(
                    "Certificate authority", "ca", if (acme.staging || acme.directory == LETS_ENCRYPT_STAGING) CA_STAGING else CA_PRODUCTION,
                    listOf(CA_PRODUCTION to "Let's Encrypt", CA_STAGING to "Let's Encrypt (test)"),
                    hint = t("Another ACME CA without external account binding (EAB) can be set as acme.directory in kovexy.json."),
                    help = "acme.ca",
                )
                textField("Contact mail", "email", acme.email, required = false, hint = t("Optional."))
                div("btn-row") { submit("Save ACME settings") }
            }
        }
    }
}
