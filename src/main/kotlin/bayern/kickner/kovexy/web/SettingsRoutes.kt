package bayern.kickner.kovexy.web

import bayern.kickner.kovexy.i18n.LANGUAGES
import bayern.kickner.kovexy.i18n.t
import bayern.kickner.klogger.KLogger
import bayern.kickner.klogger.staticLog
import bayern.kickner.kovexy.Kovexy
import bayern.kickner.kovexy.OWNER_ONLY_FILE
import bayern.kickner.kovexy.setPermissions
import bayern.kickner.kovexy.auth.MIN_PASSWORD_LENGTH
import bayern.kickner.kovexy.auth.hashPassword
import bayern.kickner.kovexy.auth.verifyPassword
import bayern.kickner.kovexy.backup.MAX_BACKUP_BYTES
import bayern.kickner.kovexy.backup.backupFileName
import bayern.kickner.kovexy.backup.createBackupFile
import bayern.kickner.kovexy.backup.restoreBackup
import bayern.kickner.kovexy.config.ADMIN_HOST
import bayern.kickner.kovexy.config.KovexyConfig
import bayern.kickner.kovexy.audit.AuditAction
import bayern.kickner.kovexy.config.LimitsConfig
import bayern.kickner.kovexy.config.LoginMode
import bayern.kickner.kovexy.config.OidcConfig
import bayern.kickner.kovexy.formatTimestamp
import io.ktor.http.ContentDisposition
import io.ktor.http.ContentType
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.http.Parameters
import io.ktor.http.content.PartData
import io.ktor.http.content.forEachPart
import io.ktor.server.application.ApplicationCall
import io.ktor.server.http.content.LocalFileContent
import io.ktor.server.request.receiveMultipart
import bayern.kickner.kovexy.receiveForm
import io.ktor.server.response.header
import io.ktor.server.response.respond
import io.ktor.server.response.respondRedirect
import io.ktor.server.routing.Route
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import io.ktor.utils.io.jvm.javaio.copyTo
import java.io.File
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.time.Duration
import kotlin.time.Duration.Companion.minutes
import kotlinx.html.FormMethod
import kotlinx.html.FormEncType
import kotlinx.html.InputType
import kotlinx.html.div
import kotlinx.html.fieldSet
import kotlinx.html.form
import kotlinx.html.input
import kotlinx.html.label
import kotlinx.html.legend
import kotlinx.html.p
import kotlinx.html.radioInput
import kotlinx.html.span
import kotlinx.html.table
import kotlinx.html.tbody
import kotlinx.html.th
import kotlinx.html.thead
import kotlinx.html.tr

private const val TAG = "Settings"

/** Settings, password, backup and restore, like Dirl's "Settings" and Zoraxy's "Utilities". */
fun Route.settingsRoutes(kovexy: Kovexy) {
    get("/settings") { call.settingsPage(kovexy, emptyList(), null) }

    post("/settings") {
        val params = call.receiveForm()
        val problems = mutableListOf<String>()
        val current = kovexy.config
        val idle = parseDuration("Session idle timeout", params["idleTimeout"], problems)
        val maxAge = parseDuration("Session maximum age", params["maxAge"], problems)
        val accessLog = parseDuration("Access log retention", params["retentionAccessLog"], problems)
        val hourly = parseDuration("Hourly statistics retention", params["retentionHourly"], problems)
        val wsDelay = parseDuration("WebSocket close delay", params["webSocketCloseDelay"], problems)
        val connect = parseDuration("Backend connect timeout", params["backendConnectTimeout"], problems)
        val keepAlive = parseDuration("Backend keep-alive", params["backendKeepAlive"], problems)
        val responseTimeout = parseDuration("Backend response timeout", params["backendResponseTimeout"], problems)
        val clientIdle = parseDuration("Client idle timeout", params["clientIdleTimeout"], problems)
        val headerBytes = params["maxRequestHeaderBytes"]?.trim()?.toIntOrNull() ?: run { problems += "Request header size must be a number"; 0 }
        val maxConnections = params["maxConnections"]?.trim()?.toIntOrNull() ?: run { problems += "Maximum connections must be a number"; 0 }
        val maxAccepts = params["maxAcceptsPerSecond"]?.trim()?.toIntOrNull() ?: run { problems += "New connections per second must be a number"; 0 }
        val maxPerAddress = params["maxConnectionsPerAddress"]?.trim()?.toIntOrNull() ?: run { problems += "Connections per address must be a number"; 0 }
        val audit = parseDuration("Audit log retention", params["retentionAudit"], problems)
        val securityEvents = parseDuration("Security event retention", params["retentionSecurity"], problems)
        val port = params["adminPort"]?.trim()?.toIntOrNull() ?: run { problems += "Admin port must be a number"; 0 }
        // A longer lifetime would let a taken over session outlast its login, so changing it needs a fresh login
        val lifetimeChanged = current.admin.session.let { (idle != null && idle != it.idleTimeout) || (maxAge != null && maxAge != it.maxAge) }
        if (lifetimeChanged && call.freshLogin(kovexy).not()) return@post
        val next = if (problems.isNotEmpty()) null else { c: KovexyConfig ->
            c.copy(
                admin = c.admin.copy(
                    port = port,
                    publicUrl = params["publicUrl"].orEmpty().trim(),
                    session = c.admin.session.copy(idleTimeout = idle!!, maxAge = maxAge!!),
                ),
                trustedProxies = params["trustedProxies"].orEmpty().split('\n', ',', ' ').map { it.trim() }.filter { it.isNotEmpty() },
                retention = c.retention.copy(accessLog = accessLog!!, hourlyStats = hourly!!, audit = audit!!, securityEvents = securityEvents!!),
                updateCheck = params["updateCheck"] != null,
                webSocketCloseDelay = wsDelay!!,
                language = params["language"].orEmpty().ifEmpty { c.language },
                limits = LimitsConfig(connect!!, keepAlive!!, clientIdle!!, headerBytes, maxConnections, maxAccepts, maxPerAddress, responseTimeout!!),
            )
        }
        val saved = if (next == null) problems else call.saveConfig(params["version"], next)
        if (saved == null) {
            if (current.admin.port != kovexy.config.admin.port) staticLog(KLogger.Level.INFO, TAG) { "Admin UI moved to port ${kovexy.server.adminPort}" }
            return@post call.respondRedirect("/settings?done=settings-saved")
        }
        call.settingsPage(kovexy, saved, params["version"], params)
    }

    post("/settings/login") {
        if (call.freshLogin(kovexy).not()) return@post
        val params = call.receiveForm()
        val mode = LoginMode.entries.firstOrNull { it.name == params["loginMode"] } ?: LoginMode.PASSWORD
        val issuer = params["issuer"].orEmpty().trim()
        val existing = kovexy.config.admin.oidc
        val oidc = if (issuer.isEmpty()) null else OidcConfig(
            issuer = issuer,
            clientId = params["clientId"].orEmpty().trim(),
            // An empty field keeps the stored secret, it is never shown
            clientSecret = params["clientSecret"].orEmpty().ifEmpty { existing?.clientSecret.orEmpty() },
            allowedSubjects = params["allowedSubjects"].orEmpty().split('\n', ',', ' ').map { it.trim() }.filter { it.isNotEmpty() },
            forceReauth = params["forceReauth"] != null,
            scopes = params["scopes"].orEmpty().split(' ', ',').map { it.trim() }.filter { it.isNotEmpty() }.ifEmpty { listOf("openid", "profile") },
        )
        val modeChanged = mode != kovexy.config.admin.loginMode
        val problems = call.saveConfig(params["version"]) { it.copy(admin = it.admin.copy(loginMode = mode, oidc = oidc)) }
        if (problems == null) {
            // Sessions from the old way of logging in end, the admin's own stays
            if (modeChanged) kovexy.sessions.removeAllExcept(call.attributes[SessionTokenKey])
            return@post call.respondRedirect("/settings?done=settings-saved")
        }
        // Else saving the corrected form would keep the old secret without a word
        val again = if (params["clientSecret"].isNullOrEmpty()) emptyList() else listOf(t("Enter the client secret again, it is never sent back to this page."))
        call.settingsPage(kovexy, problems + again, params["version"], params)
    }

    post("/settings/password") {
        if (call.freshLogin(kovexy).not()) return@post
        val params = call.receiveForm()
        val currentPassword = params["current"].orEmpty()
        val newPassword = params["new"].orEmpty()
        val problems = mutableListOf<String>()
        val hash = kovexy.config.admin.passwordHash
        // The same lockout and the same two Argon2 slots as the login, a session must not guess the password or fill the heap
        val ip = call.adminClientIp
        val lockedText = { until: Long -> t("Too many failed attempts. Try again after {0}.", formatTimestamp(until)) }
        kovexy.loginThrottle.lockedUntil(ip)?.let { return@post call.settingsPage(kovexy, listOf(lockedText(it)), null, status = HttpStatusCode.TooManyRequests) }
        var acquired = false
        withTimeoutOrNull(PASSWORD_SLOT_WAIT) { passwordChecks.acquire(); acquired = true }
        if (acquired.not()) return@post call.settingsPage(kovexy, listOf(t("The server is busy, try again in a moment.")), null, status = HttpStatusCode.ServiceUnavailable)
        val currentOk = try {
            kovexy.loginThrottle.begin(ip)?.let { return@post call.settingsPage(kovexy, listOf(lockedText(it)), null, status = HttpStatusCode.TooManyRequests) }
            withContext(Dispatchers.Default) { verifyPassword(currentPassword, hash) }
        } finally {
            passwordChecks.release()
        }
        if (currentOk) kovexy.loginThrottle.success(ip) else problems += "The current password is wrong"
        if (newPassword.length < MIN_PASSWORD_LENGTH) problems += "The new password must have at least $MIN_PASSWORD_LENGTH characters"
        if (newPassword != params["repeat"]) problems += "The two new passwords differ"
        if (problems.isEmpty()) {
            val newHash = withContext(Dispatchers.Default) { hashPassword(newPassword) }
            call.saveConfig(null) { it.copy(admin = it.admin.copy(passwordHash = newHash)) }?.let { problems += it }
        }
        if (problems.isNotEmpty()) return@post call.settingsPage(kovexy, problems, null)
        kovexy.sessions.removeAllExcept(call.attributes[SessionTokenKey])
        kovexy.audit.record(call.actor, AuditAction.PASSWORD_CHANGED)
        staticLog(KLogger.Level.INFO, TAG) { "Admin password changed from ${call.adminClientIp}" }
        call.respondRedirect("/settings?done=password-changed")
    }

    post("/settings/backup") {
        val includeDatabase = call.receiveForm()["database"] != null
        val file = withContext(Dispatchers.IO) { runCatching { kovexy.createBackupFile(includeDatabase) } }.getOrElse {
            staticLog(KLogger.Level.ERROR, TAG) { "Backup failed: ${it.message}" }
            return@post call.settingsPage(kovexy, listOf("No backup created: ${it.message}"), null, status = HttpStatusCode.InternalServerError)
        }
        kovexy.audit.record(call.actor, AuditAction.BACKUP_DOWNLOADED, detail = if (includeDatabase) "with database" else "without database")
        call.response.header(HttpHeaders.ContentDisposition, ContentDisposition.Attachment.withParameter(ContentDisposition.Parameters.FileName, backupFileName(kovexy.clock())).toString())
        try {
            call.respond(LocalFileContent(file, ContentType.Application.Zip))
        } finally {
            file.delete()
        }
    }

    post("/settings/restore") {
        if (call.freshLogin(kovexy).not()) return@post
        val before = kovexy.config.admin
        // Streamed to a private file, a backup with database can be larger than the heap
        val upload = File(kovexy.dataDir, ".upload-${System.nanoTime()}.zip")
        try {
            var tooLarge = false
            call.receiveMultipart(formFieldLimit = MAX_BACKUP_BYTES + 1).forEachPart { part ->
                if (part is PartData.FileItem && part.name == "backup") withContext(Dispatchers.IO) {
                    upload.outputStream().use { out -> part.provider().copyTo(out, MAX_BACKUP_BYTES + 1) }
                    setPermissions(upload.toPath(), OWNER_ONLY_FILE)
                    tooLarge = upload.length() > MAX_BACKUP_BYTES
                }
                part.release()
            }
            if (tooLarge) return@post call.settingsPage(kovexy, listOf("Not restored: the file is larger than ${MAX_BACKUP_BYTES / 1024 / 1024} MB"), null)
            if (upload.isFile.not() || upload.length() == 0L) return@post call.settingsPage(kovexy, listOf("Choose a backup file first"), null)
            val error = withContext(Dispatchers.IO) { kovexy.restoreBackup(upload, call.actor) }
            if (error != null) return@post call.settingsPage(kovexy, listOf("Not restored: $error"), null)
        } finally {
            upload.delete()
        }
        kovexy.audit.record(call.actor, AuditAction.BACKUP_RESTORED)
        // A restored database ends every login, the own one too
        if (kovexy.sessions.get(call.attributes[SessionTokenKey], touch = false) == null) {
            call.response.cookies.append(sessionCookie("", Duration.ZERO))
            return@post call.respondRedirect("/login?done=restored-login")
        }
        // Like a change under Settings: another password or login mode ends every other session
        val after = kovexy.config.admin
        if (after.passwordHash != before.passwordHash || after.loginMode != before.loginMode) kovexy.sessions.removeAllExcept(call.attributes[SessionTokenKey])
        call.respondRedirect("/settings?done=restored")
    }

    post("/settings/sessions/end-others") {
        kovexy.sessions.removeAllExcept(call.attributes[SessionTokenKey])
        kovexy.audit.record(call.actor, AuditAction.SESSIONS_ENDED)
        call.respondRedirect("/settings?done=sessions-ended")
    }
}

/**
 * The settings page. After a refused save [form] holds what was posted, so the admin keeps the input. The field names of
 * the forms are unique, a checkbox only takes the posted state when its own form was posted (its `marker` field is there).
 */
private suspend fun ApplicationCall.settingsPage(kovexy: Kovexy, problems: List<String>, posted: String?, form: Parameters? = null, status: HttpStatusCode? = null) {
    val version = posted ?: kovexy.configStore.current.version
    val config = kovexy.config
    fun v(name: String, stored: String) = form?.get(name) ?: stored
    fun c(name: String, marker: String, stored: Boolean) = if (form?.contains(marker) == true) form[name] != null else stored
    page("Settings", session, Nav.SETTINGS, status = status ?: if (problems.isEmpty()) HttpStatusCode.OK else HttpStatusCode.BadRequest) {
        pageHeader("Settings")
        if (problems.isNotEmpty()) problems("Not saved:", problems)
        div("columns") {
            card("Login") {
                val oidc = config.admin.oidc
                form(action = "/settings/login", method = FormMethod.post, classes = "form") {
                    versionField(version)
                    fieldSet {
                        legend { labelWithHelp("Login mode", "loginMode") }
                        listOf(
                            LoginMode.PASSWORD to "Password only",
                            LoginMode.OIDC to "OIDC only",
                            LoginMode.BOTH to "OIDC, then password (second barrier if the provider has a hole)",
                        ).forEach { (mode, text) ->
                            label("check") {
                                radioInput(name = "loginMode") {
                                    value = mode.name
                                    checked = mode.name == v("loginMode", config.admin.loginMode.name)
                                }
                                span { +t(text) }
                            }
                        }
                        p("muted small") { +t("OIDC needs the public URL below. In an emergency the command line switches back: java -jar kovexy.jar login-mode=password") }
                    }
                    // Set up once and rarely touched again: folded away while it is complete, open while it is not set up or after a
                    // refused save of this form
                    val oidcState = oidc?.issuer?.let { runCatching { java.net.URI(it).host }.getOrNull() ?: it } ?: "not set up"
                    div("oidc-fields") { fold("OIDC provider", oidcState, open = oidc == null || (problems.isNotEmpty() && form?.contains("issuer") == true)) {
                        textField("Issuer", "issuer", v("issuer", oidc?.issuer.orEmpty()), required = false, placeholder = "https://id.example.com",
                            hint = t("Exactly as the provider reports it. Callback URL to register: {0}/auth/callback", config.admin.publicUrl.ifEmpty { "<${t("Public URL")}>" }))
                        div("grid-2") {
                            textField("Client ID", "clientId", v("clientId", oidc?.clientId.orEmpty()), required = false)
                            label("field") {
                                span { labelWithHelp("Client secret", "clientSecret") }
                                input(InputType.password, name = "clientSecret") {
                                    attributes["autocomplete"] = "new-password"
                                    attributes["aria-label"] = t("Client secret")
                                    placeholder = if (oidc?.clientSecret.isNullOrEmpty()) "" else t("unchanged")
                                }
                            }
                        }
                        textAreaField("Allowed subjects", "allowedSubjects", v("allowedSubjects", oidc?.allowedSubjects.orEmpty().joinToString("\n")), rows = 2,
                            hint = t("sub claims that may log in, one per line. Empty: everybody the provider lets through, then restrict the client to a group at the provider."), editor = ListEditor.ENTRIES)
                        textField("Scopes", "scopes", v("scopes", (oidc?.scopes ?: listOf("openid", "profile")).joinToString(" ")), required = false)
                        checkField("Ask for a fresh sign in every time", "forceReauth", c("forceReauth", "issuer", oidc?.forceReauth ?: true))
                    } }
                    div("btn-row") { submit("Save login settings") }
                }
            }
            card("Password") {
                form(action = "/settings/password", method = FormMethod.post, classes = "form") {
                    passwordField("Current password", "current", "current-password")
                    passwordField("New password", "new", "new-password", hint = t("At least {0} characters.", MIN_PASSWORD_LENGTH))
                    passwordField("Repeat new password", "repeat", "new-password")
                    div("btn-row") { submit("Change password") }
                }
            }
        }
        card("Sessions", "gap-top") {
                val sessions = kovexy.sessions.list()
                div("table-wrap") {
                    table("stack-mobile") {
                        thead { tr { th { +t("Since") }; th { +t("From") }; th { +t("Browser") } } }
                        tbody {
                            sessions.forEach { s ->
                                tr {
                                    cell("Since", "nowrap") { +formatTimestamp(s.createdAt) }
                                    cell("From") { +s.ip; if (s.id == session.id) span("muted small") { +t(" (this one)") } }
                                    cell("Browser") { span("small break") { attributes["title"] = s.userAgent; +shortUserAgent(s.userAgent) } }
                                }
                            }
                        }
                    }
                }
                div("btn-row gap-top") { postButton("/settings/sessions/end-others", "End all other sessions", "danger", confirm = t("End every other session?")) }
            }
        card("Server settings", "gap-top") {
            form(action = "/settings", method = FormMethod.post, classes = "form") {
                versionField(version)
                fold("Admin UI", "$ADMIN_HOST:${config.admin.port}", open = problems.isNotEmpty()) {
                    textField("Port", "adminPort", v("adminPort", config.admin.port.toString()), type = InputType.number,
                        hint = t("The admin UI listens on 127.0.0.1 only, reach it through the public URL or an SSH tunnel. Changing the port moves it at once."))
                    textField("Public URL", "publicUrl", v("publicUrl", config.admin.publicUrl), required = false, placeholder = "https://proxy.example.com",
                        hint = t("When the UI is reached through a domain whose target is 127.0.0.1:{0}. Empty for local use only.", config.admin.port))
                    selectField("Language", "language", v("language", config.language), LANGUAGES.map { it.key to it.value })
                    div("grid-2") {
                        textField("Session idle timeout", "idleTimeout", v("idleTimeout", config.admin.session.idleTimeout.toString()))
                        textField("Session maximum age", "maxAge", v("maxAge", config.admin.session.maxAge.toString()))
                    }
                }
                fold("Proxy and limits", state = null, open = problems.isNotEmpty()) {
                    textAreaField("Trusted proxies", "trustedProxies", v("trustedProxies", config.trustedProxies.joinToString("\n")), rows = 2,
                        hint = t("IPs or ranges like 192.168.1.0/24 whose X-Forwarded-For is believed. Usually empty."), editor = ListEditor.ENTRIES)
                    div("grid-2") {
                        textField("Backend connect timeout", "backendConnectTimeout", v("backendConnectTimeout", config.limits.backendConnectTimeout.toString()))
                        textField("Backend keep-alive", "backendKeepAlive", v("backendKeepAlive", config.limits.backendKeepAlive.toString()))
                        textField("Backend response timeout", "backendResponseTimeout", v("backendResponseTimeout", config.limits.backendResponseTimeout.toString()))
                        textField("Client idle timeout", "clientIdleTimeout", v("clientIdleTimeout", config.limits.clientIdleTimeout.toString()))
                        textField("Request header size (bytes)", "maxRequestHeaderBytes", v("maxRequestHeaderBytes", config.limits.maxRequestHeaderBytes.toString()), type = InputType.number)
                        textField("Maximum connections", "maxConnections", v("maxConnections", config.limits.maxConnections.toString()), type = InputType.number,
                            hint = t("All proxy connections together, 0 is unlimited. Keeps a flood from filling the memory."))
                        textField("Connections per address", "maxConnectionsPerAddress", v("maxConnectionsPerAddress", config.limits.maxConnectionsPerAddress.toString()), type = InputType.number,
                            hint = t("Open proxy connections of one address, IPv6 per /56, 0 is unlimited. Loopback and trusted proxies are not limited."))
                        textField("New connections per second", "maxAcceptsPerSecond", v("maxAcceptsPerSecond", config.limits.maxAcceptsPerSecond.toString()), type = InputType.number,
                            hint = t("0 is off. Shared by everybody, during an attack it locks normal visitors out too."))
                        textField("WebSocket close delay", "webSocketCloseDelay", v("webSocketCloseDelay", config.webSocketCloseDelay.toString()),
                            hint = t("Open WebSockets are closed after a config change, after this delay."))
                    }
                }
                fold("Data and updates", t("keeps the access log {0}", config.retention.accessLog), open = problems.isNotEmpty()) {
                    div("grid-2") {
                        textField("Keep the access log", "retentionAccessLog", v("retentionAccessLog", config.retention.accessLog.toString()))
                        textField("Keep hourly statistics", "retentionHourly", v("retentionHourly", config.retention.hourlyStats.toString()))
                        textField("Keep the audit log", "retentionAudit", v("retentionAudit", config.retention.audit.toString()))
                        textField("Keep security events", "retentionSecurity", v("retentionSecurity", config.retention.securityEvents.toString()))
                    }
                    checkField("Check for updates", "updateCheck", c("updateCheck", "adminPort", config.updateCheck), "asks GitHub at most once an hour while the UI is used")
                }
                div("btn-row sticky-save") { submit("Save settings") }
            }
        }
        div("columns gap-top") {
            card("Backup") {
                p("muted") { +t("A ZIP with kovexy.json and the certificates. It holds the private keys, keep it safe. It is not encrypted.") }
                form(action = "/settings/backup", method = FormMethod.post, classes = "form") {
                    checkField("Include the database (access log, statistics, sessions)", "database", false)
                    div("btn-row") { submit("Download backup", "") }
                }
            }
            card("Restore") {
                p("muted") { +t("Replaces the configuration and certificates and applies them at once. The current state is saved in the backups directory first.") }
                form(action = "/settings/restore", method = FormMethod.post, encType = FormEncType.multipartFormData, classes = "form") {
                    attributes["data-confirm"] = t("Restore this backup? The current configuration is replaced.")
                    label("field") {
                        span { +t("Backup file") }
                        input(InputType.file, name = "backup") { accept = ".zip,application/zip"; required = true }
                    }
                    div("btn-row") { submit("Restore", "danger") }
                }
            }
        }
    }
}

/**
 * A short name for a session list, like "Firefox on Linux". The full text is the tooltip. Anything not recognized shows the
 * first characters of the text.
 */
private fun shortUserAgent(userAgent: String): String {
    val browser = listOf("Edg/" to "Edge", "OPR/" to "Opera", "Firefox/" to "Firefox", "Chrome/" to "Chrome", "Safari/" to "Safari", "curl/" to "curl")
        .firstOrNull { (marker, _) -> marker in userAgent }?.second
    val system = listOf("Windows" to "Windows", "Android" to "Android", "iPhone" to "iOS", "iPad" to "iOS", "Mac OS X" to "macOS", "Linux" to "Linux")
        .firstOrNull { (marker, _) -> marker in userAgent }?.second
    return when {
        browser != null && system != null -> t("{0} on {1}", browser, system)
        browser != null -> browser
        else -> userAgent.take(60).ifEmpty { t("unknown") }
    }
}

/**
 * How long after a login the settings that could make a taken over session permanent may be changed: how to log in,
 * restoring a backup and the password (decided on 30.11.2026), the session lifetime (04.12.2026). The session itself is
 * not shortened.
 */
private val FRESH_LOGIN = 10.minutes

/** Whether the login of this session is at most [FRESH_LOGIN] old, otherwise answers with a page that asks for a new login. */
private suspend fun ApplicationCall.freshLogin(kovexy: Kovexy): Boolean {
    if (kovexy.clock() - session.createdAt <= FRESH_LOGIN.inWholeMilliseconds) return true
    page("Log in again", session, Nav.SETTINGS, status = HttpStatusCode.Forbidden) {
        pageHeader("Log in again")
        card {
            p {
                +t("This action needs a fresh login. Changing the login, the session lifetime, restoring a backup and changing the password only work within {0} minutes after logging in. Log in again, then repeat it.", FRESH_LOGIN.inWholeMinutes)
            }
            postButton("/logout", "Log in again", "primary")
        }
    }
    return false
}
