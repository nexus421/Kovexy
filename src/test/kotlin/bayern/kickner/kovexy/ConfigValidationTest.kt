package bayern.kickner.kovexy

import bayern.kickner.kovexy.config.DomainConfig
import bayern.kickner.kovexy.config.HeaderAction
import bayern.kickner.kovexy.config.HeaderRule
import bayern.kickner.kovexy.config.KovexyConfig
import bayern.kickner.kovexy.config.RouteConfig
import bayern.kickner.kovexy.config.Target
import bayern.kickner.kovexy.config.checkAbsoluteUrl
import bayern.kickner.kovexy.config.validateConfig
import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** Config validation: no echo of secrets in a refused URL, no header rule on Kovexy's own relay header. */
class ConfigValidationTest {
    @Test
    fun rejectedUrlsAreNotEchoed() {
        val message = checkAbsoluteUrl("webhooks[0].url", "ftp://hooks.example/secret-token?key=abc", { true })!!
        assertFalse("secret-token" in message || "abc" in message, message)
        assertTrue("ftp://hooks.example" in message, message)
    }

    /** A header rule cannot remove or replace the visitor address Kovexy hands to its admin UI. */
    @Test
    fun aHeaderRuleCannotTouchTheAdminRelay(): Unit {
        val config = KovexyConfig(domains = listOf(DomainConfig("a.test", routes = listOf(
            RouteConfig("/", target = Target.Deny(), requestHeaders = listOf(HeaderRule(HeaderAction.REMOVE, "x-kovexy-client"))),
        ))))
        assertTrue(validateConfig(config).any { "X-Kovexy-Client" in it }, validateConfig(config).toString())
    }
}
