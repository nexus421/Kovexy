package bayern.kickner.kovexy

import bayern.kickner.kovexy.audit.configDiff
import bayern.kickner.kovexy.config.DomainConfig
import bayern.kickner.kovexy.config.HeaderAction
import bayern.kickner.kovexy.config.HeaderRule
import bayern.kickner.kovexy.config.KovexyConfig
import bayern.kickner.kovexy.config.RouteConfig
import bayern.kickner.kovexy.config.Target
import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** The config diff of the audit log never shows a secret. */
class ConfigDiffTest {
    /** Values of request header rules are secrets in the audit log, like webhook headers. */
    @Test
    fun requestHeaderValuesNeverReachTheAuditLog(): Unit {
        fun config(token: String) = KovexyConfig(domains = listOf(DomainConfig("a.test", routes = listOf(
            RouteConfig("/api", target = Target.Deny(), requestHeaders = listOf(HeaderRule(HeaderAction.SET, "Authorization", "Bearer $token"))),
        ))))
        val diff = configDiff(config("old-token"), config("new-token"))
        assertFalse("old-token" in diff || "new-token" in diff, diff)
        assertTrue("* changed: request header Authorization of route /api on a.test" in diff, diff)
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
}
