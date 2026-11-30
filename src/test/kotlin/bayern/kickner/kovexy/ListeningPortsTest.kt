package bayern.kickner.kovexy

import bayern.kickner.kovexy.config.BackendConfig
import bayern.kickner.kovexy.config.BackendServerConfig
import bayern.kickner.kovexy.host.ListeningSocket
import bayern.kickner.kovexy.host.PortRow
import bayern.kickner.kovexy.host.parseProcNetTcp
import bayern.kickner.kovexy.host.portRows
import bayern.kickner.kovexy.host.readListeningSockets
import bayern.kickner.kovexy.host.userNames
import java.io.File
import java.nio.file.Files
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs

/** Reading the listening sockets of the host from `/proc/net/tcp` and `tcp6`. */
class ListeningPortsTest {
    private val tcp = """
          sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
           0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 1 1 0 100 0 0 10 0
           1: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2 1 0 100 0 0 10 0
           2: 0100007F:1F90 0100007F:9C40 01 00000000:00000000 00:00000000 00000000  1000        0 3 1 0 100 0 0 10 0
           3: 0500000A:0BB8 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 4 1 0 100 0 0 10 0
    """.trimIndent()
    private val tcp6 = """
          sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
           0: 00000000000000000000000000000000:0BB8 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 5 1 0 100 0 0 10 0
           1: 00000000000000000000000001000000:20FB 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 6 1 0 100 0 0 10 0
    """.trimIndent()

    @Test
    fun parsesIpv4ListenersOnly(): Unit {
        assertEquals(
            listOf(ListeningSocket("127.0.0.1", 8080, 1000), ListeningSocket("0.0.0.0", 22, 0), ListeningSocket("10.0.0.5", 3000, 0)),
            parseProcNetTcp(tcp),
        )
    }

    @Test
    fun parsesIpv6(): Unit {
        assertEquals(listOf(ListeningSocket("::", 3000, 0), ListeningSocket("::1", 8443, 1000)), parseProcNetTcp(tcp6))
    }

    @Test
    fun rowsHideOwnPortsAndSshMergeAnyAddressesAndMarkUsedPorts(): Unit {
        val sockets = parseProcNetTcp(tcp) + parseProcNetTcp(tcp6) +
            listOf(ListeningSocket("0.0.0.0", 443, 0), ListeningSocket("::", 9000, 0), ListeningSocket("0.0.0.0", 9000, 0))
        val backends = listOf(BackendConfig("app", listOf(BackendServerConfig("localhost:8080"))))
        val rows = portRows(sockets, hidden = setOf(22, 443), backends = backends, users = mapOf(1000 to "marvin"))
        assertEquals(
            listOf(
                PortRow("10.0.0.5:3000", 3000, "0", null),
                PortRow("[::1]:3000", 3000, "0", null),
                PortRow("127.0.0.1:8080", 8080, "marvin", "app"),
                PortRow("[::1]:8443", 8443, "marvin", null),
                PortRow("127.0.0.1:9000", 9000, "0", null),
            ),
            rows,
        )
    }

    @Test
    fun unreadableProcIsAFailure(): Unit {
        assertIs<ResultOf2.Failure<String>>(readListeningSockets(File("/nonexistent")))
    }

    @Test
    fun userNamesFromPasswd(): Unit {
        val file = Files.createTempFile("passwd", "").toFile()
        try {
            file.writeText("root:x:0:0::/root:/bin/sh\nmarvin:x:1000:1000::/home/marvin:/bin/fish\nbroken line\n")
            assertEquals(mapOf(0 to "root", 1000 to "marvin"), userNames(file))
        } finally {
            file.delete()
        }
    }
}
