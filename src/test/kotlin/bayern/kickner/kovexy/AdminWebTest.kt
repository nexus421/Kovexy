package bayern.kickner.kovexy

import bayern.kickner.kovexy.auth.hashPassword
import bayern.kickner.kovexy.backup.restoreBackup
import bayern.kickner.kovexy.backup.writeBackup
import bayern.kickner.kovexy.web.Icon
import bayern.kickner.kovexy.web.Nav
import kotlinx.coroutines.runBlocking
import java.io.ByteArrayOutputStream
import java.net.URLEncoder
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import bayern.kickner.kovexy.stats.BanTable
import org.jetbrains.exposed.v1.jdbc.batchInsert
import org.jetbrains.exposed.v1.jdbc.selectAll
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** The admin UI: guards, login, saving through forms, backup. */
private const val SESSION_COOKIE_NAME = "__Host-kovexy-session="

class AdminWebTest {
    private val password = "test password 123"
    private lateinit var harness: Harness
    private val origin get() = "http://127.0.0.1:${harness.adminPort}"

    @BeforeTest
    fun setUp() {
        harness = Harness("""{ "admin": { "port": ADMIN_PORT, "passwordHash": "${hashPassword(password)}" } }""")
    }

    @AfterTest
    fun tearDown() = harness.close()

    private fun form(vararg fields: Pair<String, String>) =
        fields.joinToString("&") { (k, v) -> "${URLEncoder.encode(k, Charsets.UTF_8)}=${URLEncoder.encode(v, Charsets.UTF_8)}" }.toByteArray()

    private fun post(path: String, body: ByteArray, cookie: String? = null, origin: String? = this.origin) = rawRequest(
        harness.adminPort, "127.0.0.1:${harness.adminPort}", path, method = "POST", body = body,
        headers = listOfNotNull("Content-Type" to "application/x-www-form-urlencoded", origin?.let { "Origin" to it }, cookie?.let { "Cookie" to it }),
    )

    private fun get(path: String, cookie: String? = null) =
        rawRequest(harness.adminPort, "127.0.0.1:${harness.adminPort}", path, headers = listOfNotNull(cookie?.let { "Cookie" to it }))

    private fun login(): String {
        val response = post("/login", form("password" to password))
        // 200 with a same-site refresh, so the SameSite=Strict cookie also works after an OIDC redirect
        assertEquals(200, response.status)
        return response.headerAll("Set-Cookie").first { it.startsWith(SESSION_COOKIE_NAME) }.substringBefore(';')
    }

    @Test
    fun navigationHasIcons(): Unit = run {
        val page = get("/", login()).text
        val nav = page.substringAfter("<nav class=\"side-nav\"").substringBefore("</nav>")
        Nav.entries.forEach { assertTrue(nav.contains("<path d=\"${it.icon.path}\""), "Icon of ${it.name}") }
        assertTrue(page.contains("<path d=\"${Icon.LOGOUT.path}\""), "Logout button")
        // app.css draws the menu symbol itself (.menu > summary::before), an icon there would show it twice
        val menu = page.substringAfter("<summary class=\"btn sm\">").substringBefore("</summary>")
        assertTrue(menu.contains("<svg").not(), "No icon in the phone menu button: $menu")
    }

    @Test
    fun guardsAndHeaders(): Unit = run {
        assertEquals(302, get("/").status)
        assertEquals("/login", get("/domains").header("Location"))
        assertEquals(200, get("/healthz").status)
        assertEquals(200, get("/static/app.css").status)
        val login = get("/login")
        assertEquals(200, login.status)
        assertTrue(login.header("Content-Security-Policy")!!.contains("script-src 'self'"))
        assertEquals("nosniff", login.header("X-Content-Type-Options"))
        assertTrue(login.text.contains("protected by a password only"), "The warning shows on the login page")
        assertEquals(403, post("/login", form("password" to password), origin = null).status, "Posts need an allowed Origin")
        assertEquals(403, post("/login", form("password" to password), origin = "https://evil.test").status)
        assertEquals(401, post("/domains/new", form()).status, "Posts need a session")
    }

    /** Without country data a country allow list lets nobody in by country, the status page has to say so. */
    @Test
    fun statusWarnsWithoutCountryDataWhenCountriesAreAllowed(): Unit = run {
        harness.close()
        // A file where the directory belongs: the country data can never load
        harness = Harness(
            """{ "admin": { "port": ADMIN_PORT, "passwordHash": "${hashPassword(password)}" }, "accessProfiles": [ { "name": "home", "allowCountries": ["DE"] } ] }""",
            prepare = { java.io.File(it, "geo").writeText("no directory") },
        )
        assertTrue(get("/", login()).text.contains("No country data is loaded"), "The status page warns")
    }

    /** The folds of an access profile count their entries in singular and plural. */
    @Test
    fun accessProfileFoldsCountEntries(): Unit = run {
        harness.close()
        harness = Harness(
            """{ "admin": { "port": ADMIN_PORT, "passwordHash": "${hashPassword(password)}" },
                 "accessProfiles": [ { "name": "p", "denyCountries": ["KP"], "allowIps": ["10.0.0.0/8"], "allowCountries": ["DE"] } ] }""",
        )
        val page = get("/access/p", login()).text
        assertTrue(page.contains("<span class=\"fold-state\">1 entry</span>"), "One block list entry")
        assertTrue(page.contains("<span class=\"fold-state\">2 entries</span>"), "Two allow list entries")
    }

    @Test
    fun formsCarryHelpTexts(): Unit = run {
        val cookie = login()
        val settings = get("/settings", cookie).text
        assertTrue(settings.contains("class=\"help-btn\""), "The settings fields have a question mark")
        assertTrue(settings.contains("Largest size of all request headers") || settings.contains("largest size of all request headers"), "With the text behind it")
        // The same field name on two pages must not show the text of the other page
        assertTrue(get("/webhooks/new", cookie).text.contains("The address Kovexy sends the POST request to."))
        assertTrue(get("/domains/new", cookie).text.contains("The exact name this domain serves"))
    }

    @Test
    fun loginLockoutAndSession(): Unit = run {
        assertEquals(401, post("/login", form("password" to "wrong")).status)
        val cookie = login()
        assertTrue(cookie.startsWith("__Host-kovexy-session="))
        val status = get("/", cookie)
        assertEquals(200, status.status)
        assertTrue(status.text.contains("protected by a password only"), "The banner shows on every page")
        repeat(5) { post("/login", form("password" to "wrong")) }
        assertEquals(429, post("/login", form("password" to password)).status, "Locked out after five failures")
        assertEquals(200, get("/", cookie).status, "Existing sessions stay")
        assertEquals(302, post("/logout", ByteArray(0), cookie).status)
        assertEquals(302, get("/", cookie).status)
    }

    @Test
    fun savingThroughFormsAppliesAndDetectsConflicts(): Unit = run {
        val cookie = login()
        val version = harness.store.current.version
        val created = post("/backends/new", form(
            "version" to version, "name" to "app", "address" to "127.0.0.1:9",
            "healthPath" to "", "expectStatus" to "200", "interval" to "30s", "timeout" to "5s",
        ), cookie)
        assertEquals(302, created.status, created.text)
        assertEquals("app", harness.kovexy.config.backends.single().name)

        val stale = post("/domains/new", form("version" to version, "name" to "a.test", "enabled" to "on"), cookie)
        assertEquals(400, stale.status)
        assertTrue(stale.text.contains("changed since this page was loaded"))

        val invalid = post("/domains/new", form("version" to harness.store.current.version, "name" to "*.test"), cookie)
        assertEquals(400, invalid.status)
        assertTrue(invalid.text.contains("without wildcard"))

        val domain = post("/domains/new", form("version" to harness.store.current.version, "name" to " A.test ", "enabled" to "on", "targetType" to "backend", "backend" to "app"), cookie)
        assertEquals(302, domain.status)
        assertEquals("a.test", harness.kovexy.config.domains.single().name, "Trimmed and lower case")
        assertEquals(502, harness.https("a.test").status, "The new domain works at once (its backend is down)")

        // The same form changes the target and the header rules, the fields of other target kinds are ignored
        val withHeaders = post("/domains/0", form(
            "version" to harness.store.current.version, "name" to "a.test", "enabled" to "on", "targetType" to "backend", "backend" to "app",
            "responseHeaders" to "set X-Frame-Options: DENY", "action" to "security-headers",
        ), cookie)
        assertEquals(200, withHeaders.status, "The template only fills the form")
        assertTrue("Strict-Transport-Security" in withHeaders.text && "X-Frame-Options: DENY" in withHeaders.text)
        assertTrue(harness.kovexy.config.domains.single().responseHeaders.isEmpty(), "Nothing saved yet")
        val redirect = post("/domains/0", form(
            "version" to harness.store.current.version, "name" to "a.test", "enabled" to "on", "targetType" to "redirect", "url" to "https://b.test",
            "redirectStatus" to "301", "backend" to "app", "root" to "/tmp", "responseHeaders" to "set X-Frame-Options: DENY", "action" to "save",
        ), cookie)
        assertEquals(302, redirect.status, redirect.text)
        val saved = harness.kovexy.config.domains.single()
        assertEquals(bayern.kickner.kovexy.config.Target.Redirect("https://b.test", 301, keepPath = false), saved.target, "An unticked box is off")
        assertEquals("X-Frame-Options", saved.responseHeaders.single().name)
        val broken = post("/domains/0", form("version" to harness.store.current.version, "name" to "a.test", "targetType" to "none", "requestHeaders" to "bogus"), cookie)
        assertEquals(400, broken.status)
        assertTrue("must start with set, add or remove" in broken.text && "bogus" in broken.text, "The typed text stays")
        val none = post("/domains/0", form("version" to harness.store.current.version, "name" to "a.test", "enabled" to "on", "targetType" to "none"), cookie)
        assertEquals(302, none.status)
        assertEquals(null, harness.kovexy.config.domains.single().target)
        assertEquals(404, harness.https("a.test").status, "Nothing yet answers 404")
        assertTrue(harness.store.backupDir.listFiles()!!.isNotEmpty(), "Every save keeps a copy of the previous file")
    }

    /** The OIDC provider section folds away once it is set up, it is opened only while missing. */
    @Test
    fun oidcSectionFoldsAwayWhenSetUp(): Unit = runBlocking {
        val cookie = login()
        val fold = Regex("<details class=\"fold\"( open=\"open\")?><summary class=\"fold-title\"><span class=\"fold-name\">OIDC provider")
        assertEquals(" open=\"open\"", fold.find(get("/settings", cookie).text)?.groupValues?.get(1), "Open while not set up")
        harness.kovexy.configStore.update { it.copy(admin = it.admin.copy(oidc = bayern.kickner.kovexy.config.OidcConfig("https://id.example.com", "kovexy", "secret"))) }
        val page = get("/settings", cookie).text
        assertEquals("", fold.find(page)?.groupValues?.get(1), "Folded once set up")
        assertTrue("id.example.com</span>" in page, "The folded section names the provider")
    }

    /** The CA select picks Let's Encrypt or its test servers, a CA set in kovexy.json is only shown and kept. */
    @Test
    fun acmeCaSelectKeepsOwnCa(): Unit = runBlocking {
        val cookie = login()
        fun save(ca: String) = assertEquals(302, post("/certificates/acme", form("version" to harness.store.current.version, "ca" to ca, "email" to ""), cookie).status)
        save("staging")
        assertEquals(bayern.kickner.kovexy.config.LETS_ENCRYPT_STAGING, harness.kovexy.config.acme.effectiveDirectory)
        save("production")
        assertEquals(bayern.kickner.kovexy.config.LETS_ENCRYPT_PRODUCTION, harness.kovexy.config.acme.effectiveDirectory)

        val own = "https://ca.example.com/directory"
        harness.kovexy.configStore.update { it.copy(acme = it.acme.copy(directory = own)) }
        val page = get("/certificates", cookie).text
        assertTrue(page.contains(own), "The own CA is shown")
        assertTrue(page.contains("name=\"ca\"").not(), "No select that would replace it")
        assertEquals(302, post("/certificates/acme", form("version" to harness.store.current.version, "email" to "admin@example.com"), cookie).status)
        assertEquals(own, harness.kovexy.config.acme.directory, "Saving the form keeps the own CA")
        assertEquals("admin@example.com", harness.kovexy.config.acme.email)
    }

    /** The security page shows the newest 200 bans and the total, all of them could fill the heap. */
    @Test
    fun securityPageShowsAtMost200Bans(): Unit = run {
        val now = System.currentTimeMillis()
        harness.kovexy.storage.tx {
            BanTable.batchInsert(0 until 250) { i ->
                this[BanTable.key] = "10.2.${i / 256}.${i % 256}"
                this[BanTable.reason] = "trap"
                this[BanTable.domain] = "a.test"
                this[BanTable.createdAt] = now
                this[BanTable.expiresAt] = now + 3_600_000
            }
        }
        harness.kovexy.bans.reload()
        val page = get("/security", login()).text
        assertEquals(200, "/security/lift".toRegex().findAll(page).count())
        assertTrue("The newest 200 of 250 bans." in page, "the total is shown")
    }

    @Test
    fun backupRoundTrip(): Unit = runBlocking {
        val cookie = login()
        post("/backends/new", form(
            "version" to harness.store.current.version, "name" to "keep", "address" to "127.0.0.1:9",
            "expectStatus" to "200", "interval" to "30s", "timeout" to "5s",
        ), cookie)
        harness.kovexy.bans.ban(java.net.InetAddress.getByName("203.0.113.9"), kotlin.time.Duration.parse("1h"), "test", "x")
        // Bans are written in the background
        repeat(50) { if (harness.kovexy.storage.tx { bayern.kickner.kovexy.stats.BanTable.selectAll().count() } == 0L) Thread.sleep(50) }
        val download = post("/settings/backup", form("database" to "on"), cookie)
        assertEquals(200, download.status)
        assertEquals("application/zip", download.header("Content-Type"))
        val zip = download.body

        harness.kovexy.configStore.update { it.copy(backends = emptyList()) }
        assertNull(harness.kovexy.backends.backend("keep"))
        assertTrue(harness.kovexy.bans.lift("203.0.113.9"))
        assertNull(harness.kovexy.restoreBackup(zip.toTempFile()))
        assertNotNull(harness.kovexy.backends.backend("keep"), "Restored and applied")
        assertNotNull(harness.kovexy.bans.banOf(java.net.InetAddress.getByName("203.0.113.9")), "Bans of the restored database are enforced at once")
        assertTrue(harness.store.backupDir.listFiles()!!.any { it.name.startsWith("restore-") })
        // The backup holds the session of this login, a restore must not bring sessions back
        assertEquals(302, get("/", cookie).status, "A restored database ends every admin login")

        val evil = ByteArrayOutputStream().also { out ->
            java.util.zip.ZipOutputStream(out).use { z ->
                z.putNextEntry(java.util.zip.ZipEntry("../../etc/cron.d/x"))
                z.write(1)
                z.closeEntry()
            }
        }.toByteArray()
        assertTrue(harness.kovexy.restoreBackup(evil.toTempFile())!!.contains("Unexpected file"))
        val dotDot = ByteArrayOutputStream().also { out ->
            java.util.zip.ZipOutputStream(out).use { z ->
                z.putNextEntry(java.util.zip.ZipEntry("certs/../privkey.pem"))
                z.write(1)
                z.closeEntry()
            }
        }.toByteArray()
        assertTrue(harness.kovexy.restoreBackup(dotDot.toTempFile())!!.contains("Unexpected file"))
        val copy = ByteArrayOutputStream().also { harness.kovexy.writeBackup(it, includeDatabase = false) }
        assertTrue(copy.size() > 0)
    }

    @Test
    fun basicAuthPasswordsOfAnyLengthWithHint(): Unit = run {
        val cookie = login()
        fun save(password: String, version: String = harness.store.current.version, name: String = "p") = post("/access/new", form(
            "version" to version, "name" to name, "banDuration" to "1h", "exploitResponse" to "FORBIDDEN",
            "basicEnabled" to "on", "realm" to "Restricted", "userCount" to "1", "u0.name" to "ann", "u0.password" to password, "method.GET" to "on",
        ), cookie)
        val short = save("x")
        assertEquals(302, short.status, short.text)
        assertEquals("/access?done=profile-saved-short-password", short.header("Location"))
        assertTrue(get("/access?done=profile-saved-short-password", cookie).text.contains("shorter than 12 characters"))
        assertEquals("ann", harness.kovexy.config.accessProfiles.single().basicAuth!!.users.single().name, "A one character password is accepted")
        assertEquals("/access?done=profile-saved", save("a long enough password", name = "q").header("Location"))
    }

    @Test
    fun aiCrawlerListIsEditedOnTheAccessPage(): Unit = run {
        val cookie = login()
        val page = get("/access", cookie).text
        assertTrue(page.contains("Shipped list (") && page.contains("gptbot"), "The shipped names are listed")
        val saved = post("/access/ai-crawlers", form("version" to harness.store.current.version, "add" to "MyScraper\n\n  OtherBot ", "ignore" to "GPTBot"), cookie)
        assertEquals(302, saved.status, saved.text)
        assertEquals(listOf("MyScraper", "OtherBot"), harness.kovexy.config.aiCrawlers.add)
        assertEquals(listOf("GPTBot"), harness.kovexy.config.aiCrawlers.ignore)
        val tooLong = post("/access/ai-crawlers", form("version" to harness.store.current.version, "add" to "x".repeat(300)), cookie)
        assertEquals(400, tooLong.status)
        assertTrue(tooLong.text.contains("longer than 200"))
    }

    private fun run(block: () -> Unit) = block()
}

private fun ByteArray.toTempFile(): java.io.File = java.io.File.createTempFile("kovexy-backup", ".zip").also { it.deleteOnExit(); it.writeBytes(this) }
