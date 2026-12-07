package bayern.kickner.kovexy

import bayern.kickner.kovexy.config.AccessProfile
import bayern.kickner.kovexy.config.DyndnsClient
import bayern.kickner.kovexy.config.KovexyConfig
import bayern.kickner.kovexy.dyndns.DyndnsEndpoint
import bayern.kickner.kovexy.dyndns.DyndnsStore
import bayern.kickner.kovexy.dyndns.NOBODY_ALLOW_ENTRY
import bayern.kickner.kovexy.dyndns.withDyndnsAllowIps
import java.io.File
import java.nio.file.Files
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals

/**
 * An address counts only while the password it was reported with is the client's password. Before 07.12.2026 a new
 * password kept the address a leaked one had reported on the allow lists until the next report (audit run 3, F10).
 */
class DyndnsPasswordChangeTest {
    private fun basic(password: String) = "Basic " + Base64.getEncoder().encodeToString("home:$password".toByteArray())

    @Test
    fun aNewPasswordDropsTheAddressReportedWithTheOldOne(): Unit {
        val dir = Files.createTempDirectory("dyndns-test").toFile()
        try {
            val file = File(dir, "state.json")
            val store = DyndnsStore(file)
            var config = KovexyConfig(accessProfiles = listOf(AccessProfile("p")), dyndnsClients = listOf(DyndnsClient("home", sha256Hex("leaked"), listOf("p"))))
            val endpoint = DyndnsEndpoint({ config }, store, {})
            fun allow() = withDyndnsAllowIps(config, store).accessProfiles.single().allowIps

            assertEquals(200, endpoint.answer("GET", basic("leaked"), "myip=1.2.3.4", "1.2.3.4").status)
            assertEquals(listOf("1.2.3.4/32"), allow())

            config = config.copy(dyndnsClients = listOf(DyndnsClient("home", sha256Hex("new one"), listOf("p"))))
            assertEquals(listOf(NOBODY_ALLOW_ENTRY), allow(), "the old report no longer counts, the profile is closed")
            assertEquals(listOf(NOBODY_ALLOW_ENTRY), withDyndnsAllowIps(config, DyndnsStore(file)).accessProfiles.single().allowIps, "after a restart too")

            assertEquals(200, endpoint.answer("GET", basic("new one"), "myip=8.8.8.8", "8.8.8.8").status)
            assertEquals(listOf("8.8.8.8/32"), allow(), "a report with the new password counts")
        } finally {
            dir.deleteRecursively()
        }
    }
}
