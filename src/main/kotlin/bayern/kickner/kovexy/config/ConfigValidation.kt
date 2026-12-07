package bayern.kickner.kovexy.config

import bayern.kickner.kovexy.proxy.ADMIN_RELAY_HEADER
import bayern.kickner.kovexy.proxy.REFUSED_METHODS
import bayern.kickner.kovexy.i18n.LANGUAGES
import bayern.kickner.kovexy.auth.MAX_HASH_MEMORY_MIB
import bayern.kickner.kovexy.auth.isValidBcryptHash
import bayern.kickner.kovexy.auth.isValidPasswordHash
import java.net.URI
import kotlin.time.Duration
import kotlin.time.Duration.Companion.days
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds

private val headerName = """[!#$%&'*+.^_`|~0-9A-Za-z-]+""".toRegex()
private val emailAddress = """[^@\s]+@[^@\s]+\.[^@\s]+""".toRegex()

/** ISO 3166 alpha-2 codes the JDK knows. */
private val countryCodes: Set<String> = java.util.Locale.getISOCountries().toSet()

private val methodName = """[A-Z]{1,20}""".toRegex()

/**
 * Checks everything that parses fine but cannot work. All problems are reported at once, so a broken file needs
 * only one round of fixing.
 *
 * @return all problems found, empty if the config is usable. No message contains a secret.
 */
fun validateConfig(config: KovexyConfig): List<String> = buildList {
    validateAdmin(config.admin)
    validateAcme(config.acme)

    if (config.language !in LANGUAGES) add("language must be one of ${LANGUAGES.keys.joinToString(", ")}")
    if (config.listeners != DEFAULT_LISTENERS) {
        add("listeners cannot be changed in this version, they are fixed to http on port 80 and https on port 443. Remove the field")
    }
    config.trustedProxies.forEachIndexed { i, range ->
        if (Cidr.parse(range) == null) add("trustedProxies[$i] \"$range\" is no IP address or CIDR range like 192.168.1.0/24")
    }

    val backendNames = config.backends.map { it.name }.toSet()
    config.backends.forEachIndexed { i, backend -> validateBackend("backends[$i]", backend) }
    config.backends.groupBy { it.name }.filter { it.value.size > 1 }.keys.forEach { add("backend name \"$it\" is used more than once") }

    validateFallback(config.fallback, backendNames)

    val profileNames = config.accessProfiles.map { it.name }.toSet()
    config.accessProfiles.forEachIndexed { i, profile -> validateProfile("accessProfiles[$i]", profile) }
    config.accessProfiles.groupBy { it.name }.filter { it.value.size > 1 }.keys.forEach { add("access profile name \"$it\" is used more than once") }

    config.domains.forEachIndexed { i, domain -> validateDomain("domains[$i]", domain, backendNames, profileNames) }
    config.dyndnsClients.forEachIndexed { i, client -> validateDyndnsClient("dyndnsClients[$i]", client, profileNames) }
    config.dyndnsClients.groupBy { it.name }.filter { it.value.size > 1 }.keys.forEach { add("dyndns client name \"$it\" is used more than once") }
    (config.aiCrawlers.add.map { "aiCrawlers.add" to it } + config.aiCrawlers.ignore.map { "aiCrawlers.ignore" to it }).forEach { (field, entry) ->
        if (entry.isBlank()) add("$field must not contain empty entries")
        if (entry.length > MAX_AI_CRAWLER_ENTRY) add("$field entry \"${entry.take(40)}...\" is longer than $MAX_AI_CRAWLER_ENTRY characters")
    }
    if (config.aiCrawlers.add.size + config.aiCrawlers.ignore.size > 1000) add("aiCrawlers has more than 1000 entries")
    // A domain that leads to the admin UI is its alone: an app or a static page on the same origin could call the admin
    // UI with the admin's cookie and a matching Origin header (decided on 30.11.2026). Redirect and deny stay allowed.
    val adminBackends = config.backends.filter { it.leadsToAdmin(config.admin) }.map { it.name }.toSet()
    config.domains.forEachIndexed { i, domain ->
        val targets = domain.routes.mapNotNull { (it.target as? Target.Backend)?.backend }.distinct()
        if (targets.none { it in adminBackends }) return@forEachIndexed
        targets.filter { it !in adminBackends }.forEach { other ->
            add("domains[$i] leads to the admin UI and must not lead to backend \"$other\" too, an app on the same origin could use the admin's login. Give the admin UI a domain of its own")
        }
        domain.routes.filter { it.target is Target.Static }.forEach { route ->
            add("domains[$i] leads to the admin UI and must not serve static files at ${route.path} too, a page there could use the admin's login. Give the admin UI a domain of its own")
        }
    }
    val domainOwners = config.domains.flatMapIndexed { i, domain -> domain.names.map { it to i } }
    domainOwners.groupBy({ it.first }, { it.second }).filter { it.value.size > 1 }.forEach { (domain, owners) ->
        add("name \"$domain\" belongs to more than one domain (domains ${owners.joinToString(", ")})")
    }

    config.webhooks.forEachIndexed { i, hook -> validateWebhook("webhooks[$i]", hook) }
    config.webhooks.groupBy { it.name }.filter { it.value.size > 1 }.keys.forEach { add("webhook name \"$it\" is used more than once") }

    validateLimits(config.limits)
    if (config.retention.accessLog < 1.days) add("retention.accessLog must be at least 1d")
    if (config.retention.hourlyStats < 1.days) add("retention.hourlyStats must be at least 1d")
    if (config.retention.audit < 1.days) add("retention.audit must be at least 1d")
    if (config.retention.securityEvents < 1.days) add("retention.securityEvents must be at least 1d")
    if (config.webSocketCloseDelay.isNegative()) add("webSocketCloseDelay must not be negative")
}

private fun MutableList<String>.validateAdmin(admin: AdminConfig) {
    if (admin.host.isBlank()) add("admin.host must not be blank")
    if (admin.port !in 1..65535) add("admin.port must be between 1 and 65535, is ${admin.port}")
    if (admin.port in DEFAULT_LISTENERS.map { it.port }) add("admin.port must not be a proxy port (80 or 443)")
    if (admin.publicUrl.isNotEmpty()) {
        checkAbsoluteUrl("admin.publicUrl", admin.publicUrl)?.let(::add)
        originProblems(admin.publicUrl).forEach(::add)
    }
    if (admin.loginMode != LoginMode.PASSWORD) {
        if (admin.oidc == null) add("admin.loginMode \"${admin.loginMode.name.lowercase()}\" needs admin.oidc")
        if (admin.publicUrl.isEmpty()) add("admin.loginMode \"${admin.loginMode.name.lowercase()}\" needs admin.publicUrl, the provider redirects back to <publicUrl>/auth/callback")
    }
    if (admin.loginMode == LoginMode.BOTH && admin.passwordHash.isEmpty()) add("admin.loginMode \"both\" needs a password, run reset-password")
    admin.oidc?.let { oidc ->
        checkAbsoluteUrl("admin.oidc.issuer", oidc.issuer)?.let(::add)
        if (oidc.clientId.isBlank()) add("admin.oidc.clientId must not be blank")
        if (oidc.clientSecret.isBlank()) add("admin.oidc.clientSecret must not be blank, register Kovexy as a confidential client")
        if ("openid" !in oidc.scopes) add("admin.oidc.scopes must contain \"openid\"")
    }
    if (admin.passwordHash.isNotEmpty() && isValidPasswordHash(admin.passwordHash).not()) {
        add("admin.passwordHash is no Argon2id hash with at most $MAX_HASH_MEMORY_MIB MiB, leave it empty to get a new password or run reset-password")
    }
    if (admin.session.idleTimeout < 1.minutes) add("admin.session.idleTimeout must be at least 1m")
    if (admin.session.idleTimeout > MAX_SESSION_IDLE) add("admin.session.idleTimeout must be at most ${MAX_SESSION_IDLE.inWholeHours}h")
    if (admin.session.maxAge > MAX_SESSION_AGE) add("admin.session.maxAge must be at most ${MAX_SESSION_AGE.inWholeHours}h")
    if (admin.session.maxAge < admin.session.idleTimeout) add("admin.session.maxAge must not be shorter than admin.session.idleTimeout")
}

/**
 * The origin check compares the browser's `Origin` header exactly with the origin of `publicUrl`. Browsers send the
 * host in lower case and leave out the default port, so any other spelling would reject every form.
 */
private fun originProblems(publicUrl: String): List<String> {
    val uri = runCatching { URI(publicUrl) }.getOrNull() ?: return emptyList()
    val host = uri.host ?: return emptyList()
    val defaultPort = when (uri.scheme) {
        "https" -> 443
        "http" -> 80
        else -> return emptyList()
    }
    return listOfNotNull(
        "admin.publicUrl must not contain the default port $defaultPort, browsers leave it out of the Origin header".takeIf { uri.port == defaultPort },
        "admin.publicUrl must use a lower case host name".takeIf { host != host.lowercase() },
        "admin.publicUrl must not contain user info".takeIf { uri.rawUserInfo != null },
        "admin.publicUrl must not contain a path, query or fragment".takeIf {
            uri.rawPath.orEmpty() !in setOf("", "/") || uri.rawQuery != null || uri.rawFragment != null
        },
        "admin.publicUrl must not end with a slash".takeIf { publicUrl.endsWith("/") },
    )
}

private fun MutableList<String>.validateAcme(acme: AcmeConfig) {
    checkAbsoluteUrl("acme.directory", acme.directory)?.let(::add)
    if (acme.email.isNotEmpty() && emailAddress.matches(acme.email).not()) add("acme.email is no valid mail address")
}

private fun MutableList<String>.validateBackend(owner: String, backend: BackendConfig) {
    if (backend.name.isBlank()) add("$owner.name must not be blank")
    val address = HostPort.parse(backend.address)
    if (address == null) add("$owner.address \"${backend.address}\" must be host:port, IPv6 as [address]:port")
    // A wildcard reaches whatever listens locally on that port, the admin UI too without being recognized (audit run 3, F4)
    if (address != null && parseIpLiteral(address.host)?.let { java.net.InetAddress.getByAddress(it).isAnyLocalAddress } == true) {
        add("$owner.address \"${backend.address}\" must not be 0.0.0.0 or ::, use 127.0.0.1 or the address of the server")
    }
    if (backend.skipCertVerify && backend.tls.not()) add("$owner.skipCertVerify only makes sense with tls")
    val check = backend.healthCheck
    if (check.path.isNotEmpty() && check.path.startsWith("/").not()) add("$owner.healthCheck.path must start with /")
    if (check.interval < 1.seconds) add("$owner.healthCheck.interval must be at least 1s")
    if (check.timeout <= Duration.ZERO) add("$owner.healthCheck.timeout must be positive")
    if (check.expectStatus !in 100..599) add("$owner.healthCheck.expectStatus must be a HTTP status code")
}

private fun MutableList<String>.validateFallback(fallback: Fallback, backends: Set<String>) {
    when (fallback) {
        is Fallback.Backend -> if (fallback.backend !in backends) add("fallback.backend \"${fallback.backend}\" does not exist")
        is Fallback.Redirect -> {
            checkAbsoluteUrl("fallback.url", fallback.url) { true }?.let(::add)
            if (fallback.status !in REDIRECT_STATUSES) add("fallback.status must be 301 or 307")
        }

        is Fallback.Static, Fallback.NotFound, Fallback.NoResponse -> Unit
    }
}

/** The redirect codes Kovexy offers, like Zoraxy. */
val REDIRECT_STATUSES = setOf(301, 307)

private fun MutableList<String>.validateDomain(owner: String, domain: DomainConfig, backends: Set<String>, profiles: Set<String>) {
    if (domain.names.isEmpty()) add("$owner needs at least one name")
    domain.names.forEach { name ->
        if (isValidHostName(name).not()) add("$owner name \"$name\" must be a lower case domain name without wildcard, port or trailing dot")
    }
    domain.names.groupBy { it }.filter { it.value.size > 1 }.keys.forEach { add("$owner lists name $it more than once") }
    domain.access?.let { if (it !in profiles) add("$owner.access \"$it\" is no access profile") }

    if (domain.dyndns && domain.routes.isNotEmpty()) add("$owner.dyndns answers only /nic/update, remove the routes of this domain")
    domain.routes.forEachIndexed { j, route -> validateRoute("$owner.routes[$j]", route, backends, profiles) }
    // Paths match in any case, so /App and /app would be the same route
    domain.routes.groupBy { it.path.lowercase() to it.match }.filter { it.value.size > 1 }.keys.forEach { (path, match) ->
        add("$owner has more than one ${match.name.lowercase()} route for $path")
    }
}

private val dyndnsClientName = "[A-Za-z0-9._-]{1,64}".toRegex()

private fun MutableList<String>.validateDyndnsClient(owner: String, client: DyndnsClient, profiles: Set<String>) {
    if (dyndnsClientName.matches(client.name).not() || client.name == "new") add("$owner.name must be 1 to 64 letters, digits, dots, underscores or hyphens, and not \"new\"")
    if (client.passwordHash.matches("[0-9a-f]{64}".toRegex()).not()) add("$owner.passwordHash must be the SHA-256 of the password as 64 lower case hex digits")
    if (client.profiles.isEmpty()) add("$owner needs at least one access profile")
    client.profiles.forEach { if (it !in profiles) add("$owner.profiles \"$it\" is no access profile") }
}

private fun MutableList<String>.validateRoute(owner: String, route: RouteConfig, backends: Set<String>, profiles: Set<String>) {
    val path = route.path
    if (path.startsWith("/").not()) add("$owner.path must start with /")
    if (route.match == MatchType.PREFIX && path.length > 1 && path.endsWith("/")) {
        add("$owner.path of a prefix route must not end with a slash, \"${path.trimEnd('/')}\" already matches everything below it")
    }
    if (path.any { it.isWhitespace() || it == '?' || it == '#' }) add("$owner.path must not contain spaces, ? or #")
    route.access?.let { if (it !in profiles) add("$owner.access \"$it\" is no access profile") }
    if (route.stripPrefix && route.target !is Target.Backend) add("$owner.stripPrefix only applies to backend targets")

    when (val target = route.target) {
        is Target.Backend -> if (target.backend !in backends) add("$owner.target.backend \"${target.backend}\" does not exist")
        is Target.Static -> if (target.root.isBlank()) add("$owner.target.root must not be blank")
        is Target.Redirect -> {
            checkAbsoluteUrl("$owner.target.url", target.url) { true }?.let(::add)
            if (target.status !in REDIRECT_STATUSES) add("$owner.target.status must be 301 or 307")
        }

        is Target.Deny -> if (target.status !in 200..599) add("$owner.target.status must be between 200 and 599")
    }
    route.requestHeaders.forEachIndexed { k, rule -> validateHeaderRule("$owner.requestHeaders[$k]", rule) }
    // Kovexy hands the visitor's address to its admin UI in this header, a rule would make every visitor one address
    // for the login lockout (audit run 3, H-10)
    if (route.requestHeaders.any { it.name.equals(ADMIN_RELAY_HEADER, ignoreCase = true) }) add("$owner.requestHeaders must not touch $ADMIN_RELAY_HEADER, Kovexy sets it itself")
    route.responseHeaders.forEachIndexed { k, rule -> validateHeaderRule("$owner.responseHeaders[$k]", rule) }
}

private fun MutableList<String>.validateHeaderRule(owner: String, rule: HeaderRule) {
    if (headerName.matches(rule.name).not()) add("$owner.name \"${rule.name}\" is no valid header name")
    if (rule.action == HeaderAction.REMOVE && rule.value.isNotEmpty()) add("$owner.value must be empty for remove")
    if (rule.value.any { it == '\r' || it == '\n' || it == '\u0000' }) add("$owner.value must not contain line breaks")
}

private fun MutableList<String>.validateWebhook(owner: String, hook: WebhookConfig) {
    if (hook.name.isBlank()) add("$owner.name must not be blank")
    checkAbsoluteUrl("$owner.url", hook.url) { true }?.let(::add)
    if (hook.template.isBlank()) add("$owner.template must not be blank")
    if (hook.events.isEmpty()) add("$owner needs at least one event")
    hook.headers.forEach { (name, value) ->
        if (headerName.matches(name).not()) add("$owner header \"$name\" is no valid header name")
        if (value.any { it == '\r' || it == '\n' || it == '\u0000' }) add("$owner header $name must not contain line breaks")
    }
    if (hook.bundleWindow < 1.seconds) add("$owner.bundleWindow must be at least 1s")
}

private fun MutableList<String>.validateLimits(limits: LimitsConfig) {
    if (limits.backendConnectTimeout <= Duration.ZERO) add("limits.backendConnectTimeout must be positive")
    if (limits.backendKeepAlive <= Duration.ZERO) add("limits.backendKeepAlive must be positive")
    if (limits.backendResponseTimeout < Duration.ZERO) add("limits.backendResponseTimeout must not be negative")
    if (limits.clientIdleTimeout < 1.seconds) add("limits.clientIdleTimeout must be at least 1s")
    if (limits.maxRequestHeaderBytes !in 1024..1024 * 1024) add("limits.maxRequestHeaderBytes must be between 1024 and 1048576")
    if (limits.maxConnections < 0) add("limits.maxConnections must not be negative, 0 is unlimited")
    if (limits.maxAcceptsPerSecond < 0) add("limits.maxAcceptsPerSecond must not be negative, 0 is off")
    if (limits.maxConnectionsPerAddress < 0) add("limits.maxConnectionsPerAddress must not be negative, 0 is unlimited")
}

private fun MutableList<String>.validateProfile(owner: String, profile: AccessProfile) {
    if (profile.name.isBlank()) add("$owner.name must not be blank")
    val where = "$owner (\"${profile.name}\")"
    (profile.denyIps.map { "denyIps" to it } + profile.allowIps.map { "allowIps" to it }).forEach { (field, range) ->
        if (Cidr.parse(range) == null) add("$where.$field \"$range\" is no IP address or CIDR range")
    }
    (profile.denyCountries.map { "denyCountries" to it } + profile.allowCountries.map { "allowCountries" to it }).forEach { (field, code) ->
        if (code !in countryCodes) add("$where.$field \"$code\" is no ISO 3166 country code like DE")
    }
    profile.allowedMethods.forEach { if (methodName.matches(it).not()) add("$where.allowedMethods \"$it\" must be an upper case HTTP method like GET") }
    profile.allowedMethods.filter { it in REFUSED_METHODS }.forEach { add("$where.allowedMethods \"$it\" is always refused with 405, remove it") }
    profile.rateLimit?.let {
        if (it.requestsPerSecond < 1) add("$where.rateLimit.requestsPerSecond must be at least 1")
        if (it.ipv6Prefix !in 16..128) add("$where.rateLimit.ipv6Prefix must be between 16 and 128")
    }
    val traps = profile.trapPaths
    traps.paths.forEach { if (it.startsWith("/").not()) add("$where.trapPaths.paths \"$it\" must start with /") }
    if (traps.banDuration < 1.minutes) add("$where.trapPaths.banDuration must be at least 1m")
    profile.captcha?.let { c ->
        if (c.siteKey.isBlank() || c.secretKey.isBlank()) add("$where.captcha needs siteKey and secretKey")
        if (c.recaptchaScore !in 0.0..1.0) add("$where.captcha.recaptchaScore must be between 0 and 1")
        if (c.sessionDuration < 1.minutes || c.sessionDuration > 30.days) add("$where.captcha.sessionDuration must be between 1m and 30d")
        c.protectedPaths.forEach { if (it.startsWith("/").not()) add("$where.captcha.protectedPaths \"$it\" must start with /") }
        c.exceptions.forEach { e ->
            if ((e.pathPrefix == null) == (e.cidr == null)) add("$where.captcha exception needs exactly one of pathPrefix and cidr")
            e.cidr?.let { if (Cidr.parse(it) == null) add("$where.captcha exception cidr \"$it\" is no IP address or CIDR range") }
            // An empty prefix would match every path and switch the captcha off (audit run-2)
            e.pathPrefix?.let { if (it.startsWith("/").not()) add("$where.captcha exception pathPrefix \"$it\" must start with /") }
        }
    }
    profile.basicAuth?.let { auth ->
        if (auth.users.isEmpty()) add("$where.basicAuth needs at least one user")
        auth.users.forEach { user ->
            if (user.name.isBlank() || ':' in user.name) add("$where.basicAuth user name \"${user.name}\" must not be blank or contain a colon")
            if (isValidBcryptHash(user.hash).not() && isValidPasswordHash(user.hash).not()) add("$where.basicAuth user \"${user.name}\" needs a bcrypt hash or an Argon2id hash with at most $MAX_HASH_MEMORY_MIB MiB")
        }
        auth.users.groupBy { it.name }.filter { it.value.size > 1 }.keys.forEach { add("$where.basicAuth user \"$it\" is listed more than once") }
        if (auth.realm.isBlank() || auth.realm.any { it == '"' || it.isISOControl() }) add("$where.basicAuth.realm must not be blank or contain quotes")
        auth.exceptions.forEach { e ->
            if ((e.pathPrefix == null) == (e.cidr == null)) add("$where.basicAuth exception needs exactly one of pathPrefix and cidr")
            e.pathPrefix?.let { if (it.startsWith("/").not()) add("$where.basicAuth exception pathPrefix \"$it\" must start with /") }
            e.cidr?.let { if (Cidr.parse(it) == null) add("$where.basicAuth exception cidr \"$it\" is no IP address or CIDR range") }
        }
    }
}

/**
 * Whether this backend is Kovexy's own admin UI: the port of [admin] on loopback, `localhost` or the admin address
 * itself. The same port on another host is somebody else's.
 */
fun BackendConfig.leadsToAdmin(admin: AdminConfig): Boolean {
    val address = HostPort.parse(this.address) ?: return false
    return address.port == admin.port && (address.host.equals("localhost", ignoreCase = true) || address.host == admin.host ||
        parseIpLiteral(address.host)?.let { java.net.InetAddress.getByAddress(it).isLoopbackAddress } == true)
}
