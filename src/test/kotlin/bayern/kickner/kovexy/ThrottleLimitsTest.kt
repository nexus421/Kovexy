package bayern.kickner.kovexy

import bayern.kickner.kovexy.access.RateLimiter
import bayern.kickner.kovexy.auth.LOGIN_MAX_FAILURES
import bayern.kickner.kovexy.auth.LOGIN_THROTTLE_MAX_ENTRIES
import bayern.kickner.kovexy.auth.LoginThrottle
import kotlin.test.Test
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.test.assertNull

/**
 * The tables per address stay bounded in a flood from many addresses. The login lockout keeps an address for 15
 * minutes, about 130 bytes each, and a failed OIDC callback can add one with every call. The rate limiter must not
 * scan its whole table on every request once it holds more than 100000 keys.
 */
class ThrottleLimitsTest {
    private val now = 1_800_000_000_000L

    /** One address per IPv6 /64, the lockout counts per /64. */
    private fun address(i: Int) = "2001:db8:%x:%x::1".format(i shr 16, i and 0xffff)

    @Test
    fun theLoginLockoutTableStaysBounded(): Unit {
        val throttle = LoginThrottle { now }
        repeat(LOGIN_THROTTLE_MAX_ENTRIES + 50_000) { throttle.begin(address(it)) }
        assertTrue(throttle.size <= LOGIN_THROTTLE_MAX_ENTRIES, "The table holds ${throttle.size} addresses")
    }

    @Test
    fun aLockoutStillWorksBelowTheLimit(): Unit {
        val throttle = LoginThrottle { now }
        repeat(1000) { throttle.begin(address(it)) }
        repeat(LOGIN_MAX_FAILURES) { throttle.begin("198.51.100.7") }
        assertNotNull(throttle.lockedUntil("198.51.100.7"))
    }

    @Test
    fun theRateLimiterStaysFastWithManyKeys(): Unit {
        val limiter = RateLimiter { now }
        repeat(150_000) { limiter.exceeded("p", "flood-$it", 10) }
        val start = System.nanoTime()
        repeat(2000) { limiter.exceeded("p", "more-$it", 10) }
        val millis = (System.nanoTime() - start) / 1_000_000
        // A scan of 150000 keys per call took about 1 ms, 2000 calls about 2 seconds
        assertTrue(millis < 400, "2000 calls took $millis ms")
    }

    @Test
    fun throttleScopesAreIndependent() {
        val throttle = LoginThrottle { 0L }
        repeat(5) { throttle.begin("1.1.1.1", "low") }
        assertNotNull(throttle.lockedUntil("1.1.1.1", "low"))
        assertNull(throttle.lockedUntil("1.1.1.1", "high"), "Another profile is not locked")
        assertNull(throttle.lockedUntil("1.1.1.1"), "Nor the admin login")
    }
}
