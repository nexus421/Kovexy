package bayern.kickner.kovexy

import bayern.kickner.kovexy.config.parseIpLiteral
import java.net.InetAddress
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** [parseIpLiteral] reads IPv4 and IPv6 literals and nothing else, it never resolves a name. */
class IpLiteralTest {
    private fun bytes(vararg values: Int) = ByteArray(values.size) { values[it].toByte() }

    private val loopback6 = bytes(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1)

    @Test
    fun literals(): Unit {
        assertContentEquals(bytes(1, 2, 3, 4), parseIpLiteral("1.2.3.4"))
        assertContentEquals(bytes(0, 0, 0, 0), parseIpLiteral("0.0.0.0"))
        assertContentEquals(bytes(255, 255, 255, 255), parseIpLiteral("255.255.255.255"))
        assertContentEquals(loopback6, parseIpLiteral("::1"))
        assertContentEquals(loopback6, parseIpLiteral("[::1]"), "the brackets Jetty puts around IPv6")
        assertContentEquals(bytes(0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1), parseIpLiteral("2001:db8::1"))
        assertContentEquals(bytes(1, 2, 3, 4), parseIpLiteral("::ffff:1.2.3.4"), "an IPv4 mapped address is the IPv4 address")
    }

    @Test
    fun noLiterals(): Unit {
        listOf(
            "", ".", "1.2.3", "1.2.3.4.5", "256.1.1.1", "1.2.3.256", "1..2.3", " 1.2.3.4", "1.2.3.4 ", "-1.2.3.4", "1.2.3.-4",
            "1.2.3.4:80", "::g", "fe80::1%eth0", "localhost", "example.com", "0x7f.0.0.1",
        ).forEach { assertNull(parseIpLiteral(it), "'$it'") }
    }

    /** Every address, written the way the JDK writes it, reads back as the same address. */
    @Test
    fun everyAddressReadsBack(): Unit {
        val random = Random(20261208)
        repeat(50_000) {
            val v4 = random.nextBytes(4)
            assertContentEquals(v4, parseIpLiteral(v4.joinToString(".") { (it.toInt() and 0xff).toString() }))
            val address = InetAddress.getByAddress(random.nextBytes(16))
            assertContentEquals(address.address, parseIpLiteral(address.hostAddress), address.hostAddress)
            assertContentEquals(address.address, parseIpLiteral("[${address.hostAddress}]"), address.hostAddress)
        }
    }

    /** Any text gives an address of 4 or 16 bytes or nothing, never an exception. */
    @Test
    fun anyTextIsSafe(): Unit {
        val random = Random(20261208)
        repeat(50_000) {
            val text = buildString { repeat(random.nextInt(0, 18)) { append("0123456789.:abcdefx[] -+%".random(random)) } }
            val result = parseIpLiteral(text)
            assertTrue(result == null || result.size == 4 || result.size == 16, "'$text'")
        }
    }
}
