package bayern.kickner.kovexy.web

import bayern.kickner.kovexy.i18n.I18n
import bayern.kickner.kovexy.i18n.t
import bayern.kickner.kovexy.Kovexy
import bayern.kickner.kovexy.auth.RECOMMENDED_PASSWORD_LENGTH
import bayern.kickner.kovexy.auth.hashBcrypt
import bayern.kickner.kovexy.config.AccessProfile
import bayern.kickner.kovexy.access.matchAiBot
import bayern.kickner.kovexy.access.shippedAiBotNames
import bayern.kickner.kovexy.stats.TOP_KEY_NO_USER_AGENT
import bayern.kickner.kovexy.stats.TopKind
import bayern.kickner.kovexy.stats.topLists
import bayern.kickner.kovexy.config.AiCrawlersConfig
import bayern.kickner.kovexy.config.BasicAuthConfig
import bayern.kickner.kovexy.config.BasicAuthException
import bayern.kickner.kovexy.config.CaptchaConfig
import bayern.kickner.kovexy.config.RecaptchaVersion
import bayern.kickner.kovexy.config.BasicAuthUser
import bayern.kickner.kovexy.config.DEFAULT_TRAP_PATHS
import bayern.kickner.kovexy.config.ExploitFilterConfig
import bayern.kickner.kovexy.config.ExploitResponse
import bayern.kickner.kovexy.config.KovexyConfig
import bayern.kickner.kovexy.config.RateLimitConfig
import bayern.kickner.kovexy.config.TrapPathsConfig
import bayern.kickner.kovexy.formatTimestamp
import io.ktor.http.HttpStatusCode
import io.ktor.http.Parameters
import io.ktor.server.application.ApplicationCall
import bayern.kickner.kovexy.receiveForm
import io.ktor.server.response.respondRedirect
import io.ktor.server.routing.Route
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.html.FlowContent
import kotlinx.html.FormMethod
import kotlinx.html.InputType
import kotlinx.html.a
import kotlinx.html.checkBoxInput
import kotlinx.html.div
import kotlinx.html.summary
import kotlinx.html.details
import kotlinx.html.fieldSet
import kotlinx.html.form
import kotlinx.html.hiddenInput
import kotlinx.html.input
import kotlinx.html.label
import kotlinx.html.legend
import kotlinx.html.option
import kotlinx.html.p
import kotlinx.html.select
import kotlinx.html.span
import kotlinx.html.table
import kotlinx.html.tbody
import kotlinx.html.td
import kotlinx.html.th
import kotlinx.html.thead
import kotlinx.html.tr
import java.util.Locale

/**
 * Empty Basic Auth rows below the existing users. One: after saving a new empty row shows up for the next user. A
 * button that adds rows without saving would show the form again without the passwords typed so far, they are never
 * sent back to the browser.
 */
private const val EMPTY_USER_ROWS = 1

/** HTTP methods offered as checkboxes. */
private val METHODS = listOf("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS")

/**
 * Every ISO country with its name in the language of the admin UI, sorted by name the way that language sorts (Österreich
 * between Oman and Pakistan, not after Z), for the country selects.
 */
private fun countries(): List<Pair<String, String>> = countryCache.getOrPut(I18n.language) {
    val locale = Locale.forLanguageTag(I18n.language)
    val collator = java.text.Collator.getInstance(locale)
    Locale.getISOCountries().map { it to Locale.of("", it).getDisplayCountry(locale) }.sortedWith(compareBy(collator) { it.second })
}

private val countryCache = java.util.concurrent.ConcurrentHashMap<String, List<Pair<String, String>>>()

/** Access profiles, like Zoraxy's "Access Control". */
fun Route.accessRoutes(kovexy: Kovexy) {
    get("/access") { call.accessPage(kovexy, emptyList(), null) }

    post("/access/ai-crawlers") {
        val params = call.receiveForm()
        val changes = AiCrawlersConfig(entries(params["add"]), entries(params["ignore"]))
        val problems = call.saveConfig(params["version"]) { it.copy(aiCrawlers = changes) }
        if (problems == null) return@post call.respondRedirect("/access?done=ai-crawlers-saved")
        call.accessPage(kovexy, problems, params["version"])
    }

    // Checks the country data against GitHub at once, in the background, the result shows on the page
    post("/access/geo-check") {
        kovexy.geo.checkNow()
        call.respondRedirect("/access?done=geo-check-started")
    }

    get("/access/new") { call.profileForm(kovexy, null, AccessProfile(""), emptyList(), null) }
    post("/access/new") {
        val params = call.receiveForm()
        val (profile, parseProblems) = profileFromForm(params, null)
        val problems = parseProblems.ifEmpty { call.saveConfig(params["version"]) { it.copy(accessProfiles = it.accessProfiles + profile) } }
        if (problems == null) return@post call.respondRedirect("/access?done=${savedKey(params)}")
        call.profileForm(kovexy, null, profile, problems, params["version"])
    }

    get("/access/{name}") {
        val profile = kovexy.config.accessProfiles.firstOrNull { it.name == call.parameters["name"] } ?: return@get call.notFoundProfile()
        call.profileForm(kovexy, profile.name, profile, emptyList(), null)
    }

    post("/access/{name}") {
        val name = call.parameters["name"]!!
        val existing = kovexy.config.accessProfiles.firstOrNull { it.name == name } ?: return@post call.notFoundProfile()
        val params = call.receiveForm()
        val (profile, parseProblems) = profileFromForm(params, existing)
        val problems = parseProblems.ifEmpty {
            call.saveConfig(params["version"]) { c -> c.copy(accessProfiles = c.accessProfiles.map { if (it.name == name) profile else it }).renameProfile(name, profile.name) }
        }
        if (problems == null) return@post call.respondRedirect("/access?done=${savedKey(params)}")
        call.profileForm(kovexy, name, profile, problems, params["version"])
    }

    post("/access/{name}/delete") {
        val name = call.parameters["name"]!!
        val existing = kovexy.config.accessProfiles.firstOrNull { it.name == name } ?: return@post call.notFoundProfile()
        val params = call.receiveForm()
        val problems = call.saveConfig(params["version"]) { c -> c.copy(accessProfiles = c.accessProfiles.filter { it.name != name }) }
        if (problems == null) return@post call.respondRedirect("/access?done=profile-deleted")
        call.profileForm(kovexy, name, existing, problems, params["version"])
    }
}

private suspend fun ApplicationCall.notFoundProfile() = errorPage(HttpStatusCode.NotFound, "Access profile not found", "This access profile does not exist (any more).")

/** The success message after saving, with a hint when a new Basic Auth password is short. */
private fun savedKey(params: Parameters): String {
    val count = params["userCount"]?.toIntOrNull()?.coerceIn(0, 100) ?: 0
    val short = params["basicEnabled"] != null && (0 until count).any { k -> params["u$k.password"].orEmpty().length in 1 until RECOMMENDED_PASSWORD_LENGTH }
    return if (short) "profile-saved-short-password" else "profile-saved"
}

private suspend fun ApplicationCall.accessPage(kovexy: Kovexy, problems: List<String>, posted: String?) {
    val config = kovexy.config
    val geo = kovexy.geo.status()
    val version = posted ?: kovexy.configStore.current.version
    page("Access", session, Nav.ACCESS, status = if (problems.isEmpty()) HttpStatusCode.OK else HttpStatusCode.BadRequest) {
        pageHeader("Access profiles", "IP and country rules, exploit filter, trap paths, rate limit, methods, captcha and Basic Auth. A domain or route uses a profile by name.") {
            linkButton("/access/new", "Add profile", "primary", icon = Icon.ADD)
        }
        if (problems.isNotEmpty()) problems("Not saved:", problems)
        card {
            if (config.accessProfiles.isEmpty()) p("muted") { +t("No access profiles yet.") }
            else div("table-wrap") {
                table("stack-mobile") {
                    thead { tr { th { +t("Profile") }; th { +t("Rules") }; th { +t("Used by") }; th { } } }
                    tbody {
                        config.accessProfiles.forEach { profile ->
                            tr {
                                td { attributes["data-label"] = t("Profile"); a(href = "/access/${urlPart(profile.name)}") { +profile.name } }
                                td { attributes["data-label"] = t("Rules"); +profileSummary(profile) }
                                td { attributes["data-label"] = t("Used by"); +usedBy(config, profile.name).ifEmpty { listOf(t("nothing")) }.joinToString(", ") }
                                td("actions") { linkButton("/access/${urlPart(profile.name)}", "Edit", "sm", icon = Icon.EDIT) }
                            }
                        }
                    }
                }
            }
        }
        card("Country data", "gap-top") {
            when {
                geo.loaded -> p { +t("{0} IP ranges loaded, data from {1}. Checked weekly against sapics/ip-location-db (user-country, PDDL).", geo.rows, geo.updatedAt?.let(::formatTimestamp) ?: "-") }
                else -> notice("warn", t("No country data is loaded: blocked countries block nobody, allowed countries let nobody in. {0}", geo.lastError ?: "The download is running."))
            }
            geo.lastError?.takeIf { geo.loaded }?.let { p("muted small") { +t("Last check failed: {0}. The old data stays in use.", it) } }
            p("muted small") {
                +t("Last check: {0}. Next check: {1}.", geo.lastCheck?.let(::formatTimestamp) ?: t("none yet"), geo.nextCheck?.let(::formatTimestamp) ?: t("soon"))
            }
            postButton("/access/geo-check", "Update now", "sm", icon = Icon.REFRESH)
        }
        card("AI crawlers", "gap-top") {
            val shipped = shippedAiBotNames
            p("muted small") {
                +t("Profiles with \"Block AI crawlers\" use the list of ai.robots.txt ({0} names, updated with every Kovexy release) and these changes. A name counts when it appears anywhere in the user agent, upper or lower case does not matter.", shipped.size)
            }
            form(action = "/access/ai-crawlers", method = FormMethod.post, classes = "form") {
                versionField(version)
                div("grid-2") {
                    textAreaField("Also block", "add", config.aiCrawlers.add.joinToString("\n"), rows = 4,
                        hint = t("One part per line, e.g. MyScraper. It does not have to be the whole user agent: every user agent that contains the part is blocked, upper or lower case does not matter."), editor = ListEditor.ENTRIES)
                    textAreaField("Do not block", "ignore", config.aiCrawlers.ignore.joinToString("\n"), rows = 4, hint = t("Names from the list below, one per line"), editor = ListEditor.ENTRIES)
                }
                div("btn-row") { submit("Save AI crawler list") }
            }
            details("gap-top") {
                summary { +t("Shipped list ({0})", shipped.size) }
                val ignored = config.aiCrawlers.ignore.map { it.trim().lowercase() }.toSet()
                p("small break") {
                    shipped.forEachIndexed { i, name ->
                        if (i > 0) +", "
                        if (name in ignored) span("muted strike") { +name } else +name
                    }
                }
            }
            frequentUserAgents(kovexy)
        }
    }
}

/** One entry per line, empty lines dropped. */
private fun entries(text: String?): List<String> = text.orEmpty().lines().map { it.trim() }.filter { it.isNotEmpty() }

/** Short list of what a profile does. */
private fun profileSummary(p: AccessProfile): String = buildList {
    if (p.denyIps.isNotEmpty() || p.denyCountries.isNotEmpty()) add(t("block list"))
    if (p.allowIps.isNotEmpty() || p.allowCountries.isNotEmpty()) add(t("allow list"))
    if (p.exploitFilter.commonExploits) add(t("exploit filter"))
    if (p.exploitFilter.aiBots) add(t("AI crawlers"))
    if (p.trapPaths.enabled) add(t("trap paths"))
    p.rateLimit?.let { add(t("{0} req/s", it.requestsPerSecond)) }
    if (p.allowedMethods.isNotEmpty()) add(p.allowedMethods.joinToString("/"))
    if (p.captcha != null) add("reCAPTCHA")
    if (p.basicAuth != null) add("Basic Auth")
}.ifEmpty { listOf(t("no rules")) }.joinToString(", ")

/** Domains, routes and DynDNS clients that use the profile [name]. */
private fun usedBy(config: KovexyConfig, name: String): List<String> = config.domains.flatMap { domain ->
    val label = domain.name
    listOfNotNull(label.takeIf { domain.access == name }) + domain.routes.filter { it.access == name }.map { "$label${it.path}" }
} + config.dyndnsClients.filter { name in it.profiles }.map { t("DynDNS client {0}", it.name) }

/** Points every domain, route and DynDNS client that uses [old] to [new], so renaming a profile keeps them working. */
private fun KovexyConfig.renameProfile(old: String, new: String): KovexyConfig {
    if (old == new) return this
    return copy(
        domains = domains.map { domain ->
            domain.copy(
                access = if (domain.access == old) new else domain.access,
                routes = domain.routes.map { if (it.access == old) it.copy(access = new) else it },
            )
        },
        dyndnsClients = dyndnsClients.map { client -> client.copy(profiles = client.profiles.map { if (it == old) new else it }) },
    )
}

/** Splits a text area into its non-empty lines, also accepting commas and spaces as separators. */
private fun lines(text: String?): List<String> = text.orEmpty().split('\n', ',', ' ').map { it.trim() }.filter { it.isNotEmpty() }

/**
 * Reads the profile form. New Basic Auth passwords are hashed with bcrypt (cost 14) here, but only when the form has no
 * problems, an empty password field keeps the stored hash of an existing user. A user without a stored hash keeps an
 * empty hash while the form is shown again, so the form asks for a new password.
 */
private suspend fun profileFromForm(params: Parameters, existing: AccessProfile?): Pair<AccessProfile, List<String>> {
    val problems = mutableListOf<String>()
    var pendingPasswords = emptyMap<String, String>()
    val rateLimit = if (params["rateEnabled"] != null) {
        RateLimitConfig(
            requestsPerSecond = params["rps"]?.trim()?.toIntOrNull() ?: run { problems += "Requests per second must be a number"; 1 },
            ipv6Prefix = params["ipv6Prefix"]?.trim()?.toIntOrNull() ?: run { problems += "The IPv6 prefix must be a number"; 64 },
        )
    } else null
    val banDuration = parseDuration("Ban duration", params["banDuration"], problems) ?: TrapPathsConfig().banDuration

    val basicAuth = if (params["basicEnabled"] != null) {
        val count = params["userCount"]?.toIntOrNull()?.coerceIn(0, 100) ?: 0
        val oldHashes = existing?.basicAuth?.users.orEmpty().associate { it.name to it.hash }
        val users = (0 until count).mapNotNull { k ->
            val name = params["u$k.name"].orEmpty().trim()
            if (name.isEmpty() || params["u$k.delete"] != null) return@mapNotNull null
            val password = params["u$k.password"].orEmpty()
            val previous = params["u$k.previous"].orEmpty()
            when {
                password.isNotEmpty() -> name to password
                oldHashes[previous] != null -> name to null
                else -> {
                    problems += "User $name needs a password"
                    name to null
                }
            }.let { (user, plain) -> Triple(user, plain, oldHashes[previous].orEmpty()) }
        }
        val exceptions = exceptionsFromText(params["exceptions"], problems)
        BasicAuthConfig(users.map { BasicAuthUser(it.first, if (it.second != null) "" else it.third) }, params["realm"].orEmpty().trim().ifEmpty { "Restricted" }, exceptions)
            .also { pendingPasswords = users.filter { it.second != null }.associate { it.first to it.second!! } }
    } else null

    val captcha = if (params["captchaEnabled"] != null) {
        CaptchaConfig(
            siteKey = params["siteKey"].orEmpty().trim(),
            // An empty field keeps the stored secret, like passwords
            secretKey = params["secretKey"].orEmpty().trim().ifEmpty { existing?.captcha?.secretKey.orEmpty() },
            recaptchaVersion = RecaptchaVersion.entries.firstOrNull { it.name == params["recaptchaVersion"] } ?: RecaptchaVersion.V2,
            recaptchaScore = params["recaptchaScore"]?.trim()?.replace(',', '.')?.toDoubleOrNull() ?: run { problems += "The score must be a number like 0.5"; 0.5 },
            sessionDuration = parseDuration("Captcha valid for", params["captchaDuration"], problems) ?: CaptchaConfig().sessionDuration,
            protectedPaths = params["captchaPaths"].orEmpty().lines().map { it.trim() }.filter { it.isNotEmpty() },
            exceptions = exceptionsFromText(params["captchaExceptions"], problems),
        )
    } else null

    val profile = AccessProfile(
        name = params["name"].orEmpty().trim(),
        denyIps = lines(params["denyIps"]),
        denyCountries = params.getAll("denyCountries").orEmpty(),
        allowIps = lines(params["allowIps"]),
        allowCountries = params.getAll("allowCountries").orEmpty(),
        allowLocal = params["allowLocal"] != null,
        exploitFilter = ExploitFilterConfig(
            commonExploits = params["commonExploits"] != null,
            aiBots = params["aiBots"] != null,
            response = ExploitResponse.entries.firstOrNull { it.name == params["exploitResponse"] } ?: ExploitResponse.FORBIDDEN,
        ),
        trapPaths = TrapPathsConfig(params["trapsEnabled"] != null, params["trapPaths"].orEmpty().lines().map { it.trim() }.filter { it.isNotEmpty() }, banDuration),
        rateLimit = rateLimit,
        allowedMethods = METHODS.filter { params["method.$it"] != null }.let {
            if (it.isEmpty()) problems += "Tick at least one method"
            if (it.size == METHODS.size) emptyList() else it
        },
        basicAuth = basicAuth,
        captcha = captcha,
    )
    // bcrypt costs about a second per user, so only for a form that can be saved
    if (problems.isNotEmpty() || pendingPasswords.isEmpty()) return profile to problems
    val hashed = withContext(Dispatchers.Default) { pendingPasswords.mapValues { hashBcrypt(it.value) } }
    val basic = profile.basicAuth ?: return profile to problems
    return profile.copy(basicAuth = basic.copy(users = basic.users.map { u -> hashed[u.name]?.let { u.copy(hash = it) } ?: u })) to problems
}

/** Exceptions as text, one per line: `path /public` or `cidr 192.168.1.0/24`. */
private fun exceptionsFromText(text: String?, problems: MutableList<String>): List<BasicAuthException> =
    text.orEmpty().lines().map { it.trim() }.filter { it.isNotEmpty() }.mapNotNull { line ->
        val value = line.substringAfter(' ', "").trim()
        when (line.substringBefore(' ').lowercase()) {
            "path" -> BasicAuthException(pathPrefix = value)
            "cidr" -> BasicAuthException(cidr = value)
            else -> {
                problems += "Exception \"$line\" must start with path or cidr"
                null
            }
        }
    }

private fun exceptionsText(list: List<BasicAuthException>) = list.joinToString("\n") { e -> e.pathPrefix?.let { "path $it" } ?: "cidr ${e.cidr}" }

private suspend fun ApplicationCall.profileForm(kovexy: Kovexy, name: String?, profile: AccessProfile, problems: List<String>, posted: String?) {
    val version = posted ?: kovexy.configStore.current.version
    val title = if (name == null) "Add access profile" else t("Access profile {0}", name)
    val action = if (name == null) "/access/new" else "/access/${urlPart(name)}"
    val users = profile.basicAuth?.users.orEmpty()
    // Users whose password is not stored yet, after a refused save the password has to be typed again
    val newUsers = users.filter { it.hash.isEmpty() }.map { it.name }.toSet()
    page(title, session, Nav.ACCESS, status = if (problems.isEmpty()) HttpStatusCode.OK else HttpStatusCode.BadRequest) {
        pageHeader(title, "Checked in this order: block lists, allow lists, exploit filter and traps, rate limit, methods, captcha, Basic Auth.") {
            linkButton("/access", "All profiles", "ghost")
        }
        if (problems.isNotEmpty()) problems("Not saved:", problems)
        card {
            form(action = action, method = FormMethod.post, classes = "form") {
                versionField(version)
                textField("Name", "name", profile.name, help = "profile.name", hint = t("Domains and routes refer to the profile by this name. Renaming updates them."))
                p("muted small") {
                    +t("Order: first the block list, a blocked IP or country is always refused, even when it is on the allow list too. Then the allow list. So you can allow a country and still block single IPs from it.")
                }
                fold("Block list", (profile.denyIps.size + profile.denyCountries.size).let(::entriesState), open = problems.isNotEmpty()) {
                    p("muted small") { +t("Matching visitors get 403. Countries only count when the country of the IP is known.") }
                    textAreaField("IPs and ranges", "denyIps", profile.denyIps.joinToString("\n"), rows = 2, hint = t("One per line, e.g. 203.0.113.7 or 198.51.100.0/24"), editor = ListEditor.ENTRIES)
                    countrySelect("Countries", "denyCountries", profile.denyCountries)
                }
                fold("Allow list", (profile.allowIps.size + profile.allowCountries.size).let(::entriesState), open = problems.isNotEmpty()) {
                    p("muted small") { +t("If one of the lists is filled, only matching visitors get in. An IP whose country is unknown does not get in.") }
                    textAreaField("IPs and ranges", "allowIps", profile.allowIps.joinToString("\n"), rows = 2, editor = ListEditor.ENTRIES)
                    countrySelect("Countries", "allowCountries", profile.allowCountries)
                    checkField("Always allow private and loopback addresses", "allowLocal", profile.allowLocal)
                }
                fold("Exploit filter", if (profile.exploitFilter.commonExploits || profile.exploitFilter.aiBots) "on" else "off", open = problems.isNotEmpty()) {
                    checkField("Block common exploits", "commonExploits", profile.exploitFilter.commonExploits, "SQL and file injection, script tags, spam, known tools (patterns of Nginx Proxy Manager)")
                    checkField("Block AI crawlers", "aiBots", profile.exploitFilter.aiBots, "by user agent, list of ai.robots.txt")
                    selectField("Answer", "exploitResponse", profile.exploitFilter.response.name, listOf(
                        "FORBIDDEN" to "403 Forbidden", "NOT_FOUND" to "404 Not Found", "BAD_REQUEST" to "400 Bad Request", "DROP" to "Empty answer (204), then close"
                    ))
                }
                fold("Trap paths", if (profile.trapPaths.enabled) "on" else "off", open = problems.isNotEmpty()) {
                    checkField("Ban whoever calls a trap path", "trapsEnabled", profile.trapPaths.enabled, "the ban counts for all domains")
                    textAreaField("Paths", "trapPaths", profile.trapPaths.paths.joinToString("\n"), rows = 5,
                        hint = t("Path prefixes, one per line. A route with match exact for exactly that path still works. Default: {0} typical scanner targets.", DEFAULT_TRAP_PATHS.size), editor = ListEditor.ENTRIES)
                    textField("Ban duration", "banDuration", profile.trapPaths.banDuration.toString())
                }
                fold("Rate limit", profile.rateLimit?.let { t("{0} per second", it.requestsPerSecond) } ?: "off", open = problems.isNotEmpty()) {
                    checkField("Limit requests per IP", "rateEnabled", profile.rateLimit != null, "more get 429")
                    div("grid-2") {
                        textField("Requests per second", "rps", (profile.rateLimit?.requestsPerSecond ?: 20).toString(), type = InputType.number, required = false)
                        textField("IPv6 prefix", "ipv6Prefix", (profile.rateLimit?.ipv6Prefix ?: 64).toString(), type = InputType.number, required = false,
                            hint = t("IPv6 addresses count per prefix, a household usually has a whole /64."))
                    }
                }
                fold("Allowed methods", if (profile.allowedMethods.isEmpty()) "all" else profile.allowedMethods.joinToString(", "), open = problems.isNotEmpty()) {
                    p("muted small") { +t("All ticked means all methods are allowed. Others get 405.") }
                    div("btn-row") {
                        METHODS.forEach { method -> checkField(method, "method.$method", profile.allowedMethods.isEmpty() || method in profile.allowedMethods) }
                    }
                }
                fold("Basic Auth", if (profile.basicAuth == null) "off" else t("on, {0} users", users.size), open = problems.isNotEmpty()) {
                    checkField("Require a login", "basicEnabled", profile.basicAuth != null, "passwords are stored as bcrypt hash")
                    textField("Realm", "realm", profile.basicAuth?.realm ?: "Restricted", required = false)
                    hiddenInput(name = "userCount") { value = (users.size + EMPTY_USER_ROWS).toString() }
                    div("table-wrap") {
                        table("stack-mobile") {
                            thead { tr { th { +t("User") }; th { +t("Password") }; th { +t("Remove") } } }
                            tbody {
                                (users.map { it.name } + List(EMPTY_USER_ROWS) { "" }).forEachIndexed { k, user ->
                                    tr {
                                        td {
                                            attributes["data-label"] = t("User")
                                            hiddenInput(name = "u$k.previous") { value = user }
                                            input(InputType.text, name = "u$k.name") { value = user; attributes["aria-label"] = t("User name"); attributes["autocomplete"] = "off" }
                                        }
                                        td {
                                            attributes["data-label"] = t("Password")
                                            input(InputType.password, name = "u$k.password") {
                                                attributes["aria-label"] = t("Password")
                                                attributes["autocomplete"] = "new-password"
                                                placeholder = if (user.isEmpty() || user in newUsers) t("new password") else t("unchanged")
                                            }
                                        }
                                        td { attributes["data-label"] = t("Remove"); if (user.isNotEmpty()) checkBoxInput(name = "u$k.delete") { attributes["aria-label"] = t("Remove user") } }
                                    }
                                }
                            }
                        }
                    }
                    p("muted small") { +t("Any length works, {0} characters or more are harder to guess.", RECOMMENDED_PASSWORD_LENGTH) }
                    textAreaField("Exceptions", "exceptions", exceptionsText(profile.basicAuth?.exceptions.orEmpty()),
                        rows = 2, hint = t("No login needed for: path /public or cidr 192.168.1.0/24, one per line."))
                }
                fold("Captcha", if (profile.captcha == null) "off" else "on", open = problems.isNotEmpty()) {
                    val captcha = profile.captcha
                    checkField("Ask for a Google reCAPTCHA", "captchaEnabled", captcha != null,
                        "visitors see a check page with 403 until they pass it. This sends visitor data to Google")
                    textField("Valid for", "captchaDuration", (captcha?.sessionDuration ?: CaptchaConfig().sessionDuration).toString(), required = false,
                        hint = t("Then the visitor is asked again. Solved captchas live in memory, a restart asks once more."))
                    textAreaField("Only these paths", "captchaPaths", captcha?.protectedPaths.orEmpty().joinToString("\n"), rows = 2,
                        hint = t("Path prefixes, one per line. Empty protects the whole domain."), editor = ListEditor.ENTRIES)
                    textAreaField("Exceptions", "captchaExceptions", exceptionsText(captcha?.exceptions.orEmpty()), rows = 2,
                        hint = t("No captcha for: path /api or cidr 192.168.1.0/24, one per line."))
                    div("grid-2") {
                        textField("reCAPTCHA site key", "siteKey", captcha?.siteKey.orEmpty(), required = false)
                        label("field") {
                            span { labelWithHelp("reCAPTCHA secret key", "secretKey") }
                            input(InputType.password, name = "secretKey") {
                                attributes["autocomplete"] = "off"
                                placeholder = if (captcha?.secretKey.isNullOrEmpty()) t("secret key") else t("unchanged")
                            }
                        }
                        selectField("reCAPTCHA version", "recaptchaVersion", (captcha?.recaptchaVersion ?: RecaptchaVersion.V2).name, listOf("V2" to "v2 (checkbox)", "V3" to "v3 (invisible, score)"))
                        textField("Minimum score (v3)", "recaptchaScore", (captcha?.recaptchaScore ?: 0.5).toString(), required = false, hint = t("0 to 1, Google suggests 0.5."))
                    }
                }
                div("btn-row sticky-save") { submit("Save profile") }
            }
        }
        if (name != null) card("Delete profile", "danger gap-top") {
            p("muted") { +t("Only possible while no domain and no route use it.") }
            postButton("$action/delete", "Delete profile", "danger", confirm = t("Delete this access profile?"), hidden = mapOf("version" to version), icon = Icon.DELETE)
        }
    }
}

/**
 * Every country as a checkbox in a scrollable list under a summary of the picked ones. `app.js` adds a filter and keeps the
 * summary current, without it the list still works.
 */
private fun FlowContent.countrySelect(label: String, name: String, selected: List<String>) = div("field") {
    span { labelWithHelp(label, name) }
    div("country-picker") {
        attributes["data-country-picker"] = "true"
        attributes["data-none"] = t("None selected")
        attributes["data-selected"] = t("{0} selected: {1}")
        details {
            summary("country-summary") { +(if (selected.isEmpty()) t("None selected") else t("{0} selected: {1}", selected.size, selected.joinToString(", "))) }
            input(type = InputType.search, classes = "country-filter") {
                attributes["placeholder"] = t("Filter countries")
                attributes["aria-label"] = t("Filter {0}", t(label))
            }
            div("country-list") {
                countries().forEach { (code, country) ->
                    label("check") {
                        checkBoxInput(name = name) {
                            value = code
                            checked = code in selected
                        }
                        span { +"$country ($code)" }
                    }
                }
            }
        }
    }
}

/** The state of a list fold: `empty`, `1 entry` or `n entries`. */
private fun entriesState(count: Int): String = when (count) {
    0 -> "empty"
    1 -> t("1 entry")
    else -> t("{0} entries", count)
}

/** User agents in the list of the most frequent ones, enough to spot a strange one. */
private const val FREQUENT_USER_AGENTS = 20

/** Days the list of the most frequent user agents covers. */
private const val FREQUENT_USER_AGENT_DAYS = 7

/**
 * The most frequent user agents of the last days over all domains, from the statistics. Each one can be copied, the
 * part worth blocking goes into "Also block" by hand. A user agent the current list blocks already is marked.
 */
private fun FlowContent.frequentUserAgents(kovexy: Kovexy) {
    val now = kovexy.clock()
    val from = kovexy.accessLog.dayStart(now - (FREQUENT_USER_AGENT_DAYS - 1) * 86_400_000L)
    // One more than shown, requests without user agent may take a place before they are left out
    val agents = kovexy.storage.topLists(from, null, FREQUENT_USER_AGENTS + 1)[TopKind.USER_AGENT].orEmpty()
        .filter { it.first != TOP_KEY_NO_USER_AGENT }.take(FREQUENT_USER_AGENTS)
    details("gap-top") {
        summary { +t("Most frequent user agents, last {0} days ({1})", FREQUENT_USER_AGENT_DAYS, agents.size) }
        p("muted small") { +t("Copy a user agent and put the part that names the client, for example the bot name, into Also block.") }
        if (agents.isEmpty()) p("muted") { +t("None.") }
        else agents.forEach { (agent, count) ->
            p("copy-label") {
                +t("{0} requests", count)
                matchAiBot(agent, kovexy.config.aiCrawlers)?.let { pill("warn", t("blocked as {0}", it)) }
            }
            copyBlock(agent)
        }
    }
}
