package bayern.kickner.kovexy

import bayern.kickner.kovexy.access.BasicAuthChecker
import bayern.kickner.kovexy.auth.hashBcrypt
import bayern.kickner.kovexy.config.AccessProfile
import bayern.kickner.kovexy.config.BasicAuthConfig
import bayern.kickner.kovexy.config.BasicAuthUser
import bayern.kickner.kovexy.proxy.isKovexyBasicCredential
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.runBlocking

/** Basic Auth of access profiles: lockout per profile, shared checks, and which credential is Kovexy's. */
class BasicAuthTest {
    @Test
    fun basicAuthRememberedLoginSurvivesOthersFailures(): Unit = runBlocking {
        val checker = BasicAuthChecker { 0L }
        val config = BasicAuthConfig(users = listOf(BasicAuthUser("bob", hashBcrypt("bob-password"))))
        fun header(user: String, password: String) = "Basic " + Base64.getEncoder().encodeToString("$user:$password".toByteArray())
        val ok = checker.check(config, header("bob", "bob-password"), "2001:db8::1", "p")
        assertTrue(ok.toString().startsWith("Ok"), ok.toString())
        // A neighbour in the same /64 tries five wrong passwords
        repeat(5) { checker.check(config, header("bob", "wrong$it"), "2001:db8::2", "p") }
        assertEquals("Locked", checker.check(config, header("bob", "x"), "2001:db8::2", "p").toString())
        assertTrue(checker.check(config, header("bob", "bob-password"), "2001:db8::1", "p").toString().startsWith("Ok"), "The remembered login still passes")
        // A user whose login is not remembered: the lockout of profile p does not reach profile other
        val carol = BasicAuthConfig(users = listOf(BasicAuthUser("carol", hashBcrypt("carol-password"))))
        assertEquals("Locked", checker.check(carol, header("carol", "carol-password"), "2001:db8::2", "p").toString())
        assertTrue(checker.check(carol, header("carol", "carol-password"), "2001:db8::2", "other").toString().startsWith("Ok"), "Another profile is not locked")
    }

    @Test
    fun parallelBasicAuthRequestsShareOneCheck(): Unit = runBlocking {
        val checker = BasicAuthChecker { 0L }
        val config = BasicAuthConfig(users = listOf(BasicAuthUser("bob", hashBcrypt("bob-password"))))
        val header = "Basic " + Base64.getEncoder().encodeToString("bob:bob-password".toByteArray())
        // More than BASIC_AUTH_CONCURRENT_CHECKS at once, like a page with many requests after the cache ran out
        val results = (1..20).map { async(Dispatchers.Default) { checker.check(config, header, "10.0.0.1", "p") } }.awaitAll()
        assertTrue(results.all { it.toString().startsWith("Ok") }, results.toString())
    }

    @Test
    fun kovexyBasicCredentialIsRecognized() {
        val profile = AccessProfile("p", basicAuth = BasicAuthConfig(users = listOf(BasicAuthUser("bob", "x"))))
        fun header(user: String) = "Basic " + Base64.getEncoder().encodeToString("$user:pw".toByteArray())
        assertTrue(isKovexyBasicCredential(header("bob"), listOf(null, profile)))
        assertFalse(isKovexyBasicCredential(header("alice"), listOf(profile)), "An app's own Basic Auth user passes")
        assertFalse(isKovexyBasicCredential("Bearer abc", listOf(profile)))
        assertFalse(isKovexyBasicCredential(header("bob"), listOf(null)))
    }
}
