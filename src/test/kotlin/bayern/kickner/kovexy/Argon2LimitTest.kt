package bayern.kickner.kovexy

import bayern.kickner.kovexy.auth.hashPassword
import bayern.kickner.kovexy.auth.isValidPasswordHash
import bayern.kickner.kovexy.config.AccessProfile
import bayern.kickner.kovexy.config.BasicAuthConfig
import bayern.kickner.kovexy.config.BasicAuthUser
import bayern.kickner.kovexy.config.KovexyConfig
import bayern.kickner.kovexy.config.validateConfig
import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * An Argon2id hash may ask for at most 64 MiB, Kovexy's own value. Before 07.12.2026 up to 1 GiB was accepted, and
 * four wrong Basic Auth passwords at once for a user with a 128 MiB hash filled the 512 MiB heap (audit run 3, F3).
 */
class Argon2LimitTest {
    private fun hash(memoryKiB: Int) = "\$argon2id\$v=19\$m=$memoryKiB,t=1,p=1\$c2FsdHNhbHRzYWx0c2FsdA\$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g"

    @Test
    fun aHashAbove64MiBIsRefused(): Unit {
        assertTrue(isValidPasswordHash(hash(65536)))
        assertFalse(isValidPasswordHash(hash(65537)))
        assertFalse(isValidPasswordHash(hash(131072)))
        assertTrue(isValidPasswordHash(hashPassword("kovexy own hash")), "Kovexy's own hashes stay valid")
    }

    @Test
    fun aBasicAuthUserWithAHeavyHashIsRefused(): Unit {
        fun errors(memoryKiB: Int) = validateConfig(KovexyConfig(accessProfiles = listOf(AccessProfile("p", basicAuth = BasicAuthConfig(listOf(BasicAuthUser("mem", hash(memoryKiB))))))))
        assertTrue(errors(65536).none { "basicAuth" in it }, errors(65536).toString())
        assertTrue(errors(131072).any { "basicAuth" in it && "64 MiB" in it }, errors(131072).toString())
    }
}
