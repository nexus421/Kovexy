package bayern.kickner.kovexy.host

import bayern.kickner.kovexy.ResultOf2
import bayern.kickner.kovexy.config.BackendConfig
import bayern.kickner.kovexy.config.HostPort
import bayern.kickner.kovexy.config.parseIpLiteral
import java.io.File
import java.net.InetAddress

/** State of a listening TCP socket in `/proc/net/tcp`. */
private const val LISTEN = "0A"

/**
 * A TCP socket that listens on this host.
 *
 * @property address The bind address as text, for example `0.0.0.0`, `::`, `127.0.0.1` or `::1`.
 * @property port The port.
 * @property uid The user that owns the socket.
 */
data class ListeningSocket(val address: String, val port: Int, val uid: Int)

/**
 * One line of the list of listening ports in the backend form.
 *
 * @property target The `host:port` a click puts into the form, an any address becomes loopback.
 * @property port The port.
 * @property user The owner's name, or the UID when it has none.
 * @property usedBy The backend that already uses this port, `null` if none.
 */
data class PortRow(val target: String, val port: Int, val user: String, val usedBy: String?)

/**
 * Reads the listening sockets from the text of `/proc/net/tcp` or `/proc/net/tcp6`. The address is hex of the
 * kernel's 32-bit words in host byte order, the port plain hex.
 */
fun parseProcNetTcp(text: String): List<ListeningSocket> = text.lineSequence().drop(1).mapNotNull { line ->
    val columns = line.trim().split(Regex("\\s+"))
    if (columns.size < 8 || columns[3] != LISTEN) return@mapNotNull null
    val (hex, portHex) = columns[1].split(':').takeIf { it.size == 2 } ?: return@mapNotNull null
    val address = decodeAddress(hex) ?: return@mapNotNull null
    val port = portHex.toIntOrNull(16) ?: return@mapNotNull null
    val uid = columns[7].toIntOrNull() ?: return@mapNotNull null
    ListeningSocket(address, port, uid)
}.toList()

/** Turns the hex address of `/proc/net/tcp` into text, `null` if it is no address. */
private fun decodeAddress(hex: String): String? = runCatching {
    if (hex.length != 8 && hex.length != 32) return null
    val bytes = hex.chunked(8).flatMap { word -> word.chunked(2).map { it.toInt(16).toByte() }.reversed() }.toByteArray()
    when (val text = InetAddress.getByAddress(bytes).hostAddress) {
        "0:0:0:0:0:0:0:0" -> "::"
        "0:0:0:0:0:0:0:1" -> "::1"
        else -> text
    }
}.getOrNull()

/** The listening sockets of this host from `tcp` and `tcp6` in [procNet], a failure when neither can be read. */
fun readListeningSockets(procNet: File = File("/proc/net")): ResultOf2<List<ListeningSocket>, String> {
    val tables = listOf("tcp", "tcp6").mapNotNull { name -> runCatching { File(procNet, name).readText() }.getOrNull() }
    if (tables.isEmpty()) return ResultOf2.Failure("${File(procNet, "tcp").path} cannot be read")
    return ResultOf2.Success(tables.flatMap(::parseProcNetTcp))
}

/** User names by UID from [passwd], empty if it cannot be read. */
fun userNames(passwd: File = File("/etc/passwd")): Map<Int, String> = runCatching {
    passwd.readLines().mapNotNull { line ->
        val fields = line.split(':')
        val uid = fields.getOrNull(2)?.toIntOrNull() ?: return@mapNotNull null
        uid to fields[0]
    }.toMap()
}.getOrDefault(emptyMap())

/**
 * The rows the backend form shows: [hidden] ports left out, an IPv4 and an IPv6 any address on the same port shown
 * once, each marked with the first of [backends] that uses it. Sorted by port, then target.
 */
fun portRows(sockets: List<ListeningSocket>, hidden: Set<Int>, backends: List<BackendConfig>, users: Map<Int, String>): List<PortRow> {
    val visible = sockets.filter { it.port !in hidden }.distinctBy { it.address to it.port }
    val anyV4 = visible.filter { it.address == "0.0.0.0" }.map { it.port }.toSet()
    return visible
        .filterNot { it.address == "::" && it.port in anyV4 }
        .map { socket -> PortRow(targetOf(socket), socket.port, users[socket.uid] ?: socket.uid.toString(), usedBy(socket, backends)) }
        .sortedWith(compareBy({ it.port }, { it.target }))
}

/** Where Kovexy reaches [socket]: loopback for an any address, otherwise the address itself. */
private fun targetOf(socket: ListeningSocket): String = when (socket.address) {
    "0.0.0.0" -> HostPort("127.0.0.1", socket.port)
    "::" -> HostPort("::1", socket.port)
    else -> HostPort(socket.address, socket.port)
}.toString()

/** The first backend with a server on the port of [socket] at a loopback address, `localhost` or its own address. */
private fun usedBy(socket: ListeningSocket, backends: List<BackendConfig>): String? = backends.firstOrNull { backend ->
    backend.servers.any { server ->
        val address = HostPort.parse(server.address) ?: return@any false
        address.port == socket.port && (address.host.equals("localhost", ignoreCase = true) || address.host == socket.address || isLoopback(address.host))
    }
}?.name

/** Whether [host] is an IP literal in the loopback range, never a DNS lookup. */
private fun isLoopback(host: String): Boolean = parseIpLiteral(host)?.let { InetAddress.getByAddress(it).isLoopbackAddress } ?: false
