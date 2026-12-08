package bayern.kickner.kovexy

import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

/** Claims Kovexy takes from an ID token. */
class IdTokenClaimsTest {
    @Test
    fun forwardedUserIsSubAndEmailNeedsVerification() {
        fun token(vararg extra: Pair<String, Any>): String {
            val now = System.currentTimeMillis() / 1000
            val claims = mapOf("iss" to "https://idp.test", "aud" to "c", "exp" to now + 60, "iat" to now, "nonce" to "n", "sub" to "u-1", "email" to "a@x.test") + extra
            val json = claims.entries.joinToString(",", "{", "}") { (k, v) -> "\"$k\":" + if (v is String) "\"$v\"" else v.toString() }
            val b64 = Base64.getUrlEncoder().withoutPadding()
            return b64.encodeToString("{}".toByteArray()) + "." + b64.encodeToString(json.toByteArray()) + "."
        }
        fun claims(token: String) = (bayern.kickner.kovexy.auth.validateIdToken(token, "https://idp.test", "c", "n", System.currentTimeMillis() / 1000) as ResultOf2.Success).value
        assertNull(claims(token()).email, "No email_verified, no email")
        assertNull(claims(token("email_verified" to false)).email)
        assertEquals("a@x.test", claims(token("email_verified" to true)).email)
        assertEquals("a@x.test", claims(token("email_verified" to "true")).email, "Some providers send a string")
    }
}
