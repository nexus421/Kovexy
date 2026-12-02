package bayern.kickner.kovexy

import bayern.kickner.kovexy.web.CertState
import bayern.kickner.kovexy.web.certificateTile
import kotlinx.html.div
import kotlinx.html.stream.createHTML
import kotlin.test.Test
import kotlin.test.assertTrue

/** The certificate tile of the status page: what counts as valid and which color it gets. */
class CertificateTileTest {
    private val now = 1_000_000_000_000L
    private val day = 86_400_000L

    private fun render(vararg certs: CertState) = createHTML().div { certificateTile(certs.toList(), now) }

    private fun assertTile(html: String, level: String, value: String, note: String) {
        assertTrue(html.contains("class=\"stat $level\""), "Level $level: $html")
        assertTrue(html.contains("<div class=\"value\">$value</div>"), "Value $value: $html")
        assertTrue(html.contains("<div class=\"note\">$note</div>"), "Note $note: $html")
    }

    /** An expired certificate is a problem and not valid, also when no renewal error is stored. */
    @Test
    fun expiredIsRedAndNotValid(): Unit =
        assertTile(render(CertState("a.test", now - 3 * day, failing = false)), "error", "0 / 1", "Expired: a.test")

    /** A failed renewal is red, the certificate itself still works until it expires and counts as valid. */
    @Test
    fun failedRenewalOfAValidCertificateStillCountsAsValid(): Unit =
        assertTile(render(CertState("a.test", now + 30 * day, failing = true)), "error", "1 / 1", "Failing: a.test")

    /** A certificate that was never issued and failed is red and not valid. */
    @Test
    fun neverIssuedAndFailingIsRed(): Unit =
        assertTile(render(CertState("a.test", null, failing = true)), "error", "0 / 1", "Failing: a.test")

    @Test
    fun expiresSoonIsYellow(): Unit =
        assertTile(render(CertState("a.test", now + 5 * day, failing = false), CertState("b.test", now + 60 * day, failing = false)), "warn", "2 / 2", "a.test expires in 5 days")
}
