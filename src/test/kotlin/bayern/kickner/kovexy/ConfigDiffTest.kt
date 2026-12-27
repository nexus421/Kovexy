package bayern.kickner.kovexy

import bayern.kickner.kovexy.audit.configDiff
import bayern.kickner.kovexy.config.DomainConfig
import bayern.kickner.kovexy.config.DyndnsClient
import bayern.kickner.kovexy.config.DyndnsRequest
import bayern.kickner.kovexy.config.HeaderAction
import bayern.kickner.kovexy.config.HeaderRule
import bayern.kickner.kovexy.config.KovexyConfig
import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** The config diff of the audit log never shows a secret. */
class ConfigDiffTest {
    /** Values of request header rules are secrets in the audit log, like webhook headers. */
    @Test
    fun requestHeaderValuesNeverReachTheAuditLog(): Unit {
        fun config(token: String) = KovexyConfig(domains = listOf(DomainConfig("a.test", requestHeaders = listOf(HeaderRule(HeaderAction.SET, "Authorization", "Bearer $token")))))
        val diff = configDiff(config("old-token"), config("new-token"))
        assertFalse("old-token" in diff || "new-token" in diff, diff)
        assertTrue("* changed: request header Authorization on a.test" in diff, diff)
    }

    @Test
    fun theOidcClientSecretStaysOutOfTheDiff() {
        val admin = bayern.kickner.kovexy.config.AdminConfig()
        val old = KovexyConfig(
            admin = admin.copy(oidc = bayern.kickner.kovexy.config.OidcConfig(issuer = "http://localhost:1", clientId = "id", clientSecret = "old-admin-secret")),
        )
        val new = old.copy(admin = old.admin.copy(oidc = old.admin.oidc!!.copy(clientSecret = "new-admin-secret")))
        val diff = configDiff(old, new)
        listOf("old-admin-secret", "new-admin-secret").forEach { assertFalse(diff.contains(it), "No secret in the diff: $diff") }
        assertTrue(diff.contains("admin.oidc.clientSecret"), diff)
    }

    /** The URL can carry the token too. Its host stays visible: that is where the token goes. */
    @Test
    fun requestSecretsStayOutOfTheDiff(): Unit {
        fun config(request: DyndnsRequest?) = KovexyConfig(dyndnsClients = listOf(DyndnsClient("home", "0".repeat(64), listOf("p"), request)))
        val old = DyndnsRequest(url = "https://old.example.com/{{token}}/old-path?ip={{ipv4}}", headers = mapOf("X-Key" to "old-key"), body = """{"a":"{{ipv4}}"}""", token = "old-token")
        val new = old.copy(url = "https://new.example.com/{{token}}/new-path?ip={{ipv4}}", headers = mapOf("X-Key" to "new-key"), token = "new-token")
        val diff = configDiff(config(old), config(new))
        listOf("old-token", "new-token", "old-key", "new-key", "old-path", "new-path").forEach { assertFalse(it in diff, "$it in $diff") }
        listOf("token", "header X-Key", "URL").forEach { assertTrue("* changed: $it of the request of DynDNS client home" in diff.lines(), "$it: $diff") }
        assertTrue("https://old.example.com/***" in diff && "https://new.example.com/***" in diff, diff)

        val added = configDiff(config(null), config(new))
        listOf("new-token", "new-key", "new-path").forEach { assertFalse(it in added, added) }
        assertTrue("\"token\": \"***\"" in added && "{{ipv4}}" in added, "a new request shows, without its secrets: $added")
        assertFalse("changed" in configDiff(config(new), config(new.copy(body = """{"b":"{{ipv4}}"}"""))), "only the body changed")
    }
}
