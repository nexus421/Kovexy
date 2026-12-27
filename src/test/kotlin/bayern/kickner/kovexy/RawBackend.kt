package bayern.kickner.kovexy

import bayern.kickner.kovexy.config.HostPort
import bayern.kickner.kovexy.tls.newEcKeyPair
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.asn1.x509.GeneralNames
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import java.io.OutputStream
import java.math.BigInteger
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.KeyStore
import java.util.Date
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicInteger
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLServerSocket
import kotlin.concurrent.thread

/**
 * A backend on a plain socket, for answers no server library would give. Every request head goes to [answer], which
 * writes to the socket itself. With [certificateName] it speaks TLS with a self-signed certificate for that DNS name,
 * limited to [protocols].
 */
class RawBackend(
    certificateName: String? = null,
    protocols: Array<String> = arrayOf("TLSv1.3", "TLSv1.2"),
    address: InetAddress = InetAddress.getByName("127.0.0.1"),
    private val answer: Socket.(head: List<String>) -> Unit,
) : AutoCloseable {
    private val server: ServerSocket =
        if (certificateName == null) ServerSocket(0, 50, address)
        else (serverTls(certificateName).serverSocketFactory.createServerSocket(0, 50, address) as SSLServerSocket).apply { enabledProtocols = protocols }

    /** The head of every request, line by line. */
    val heads = CopyOnWriteArrayList<List<String>>()

    /** Connections that carried a request. */
    val connections = AtomicInteger()

    /** Those of [connections] that Kovexy has not ended yet. */
    val open = AtomicInteger()

    /** Where it listens. */
    val address = HostPort(address.hostAddress.let { if (':' in it) "::1" else it }, server.localPort)

    init {
        thread(isDaemon = true) {
            while (server.isClosed.not()) {
                val socket = runCatching { server.accept() }.getOrNull() ?: break
                thread(isDaemon = true) { runCatching { socket.use(::serve) } }
            }
        }
    }

    private fun serve(socket: Socket) {
        val head = socket.readHead().ifEmpty { return }
        connections.incrementAndGet()
        open.incrementAndGet()
        try {
            heads += head
            socket.answer(head)
            // Until Kovexy ends the connection, or resets it
            socket.getInputStream().copyTo(OutputStream.nullOutputStream())
        } finally {
            open.decrementAndGet()
        }
    }

    override fun close() = server.close()
}

/** Reads the head of a request or answer line by line, empty if the other side ended the connection before its end. */
fun Socket.readHead(): List<String> {
    val bytes = StringBuilder()
    while (bytes.endsWith("\r\n\r\n").not()) {
        val b = getInputStream().read()
        if (b < 0) return emptyList()
        bytes.append(b.toChar())
    }
    return bytes.toString().trimEnd().split("\r\n")
}

/** Writes [text] as it is. */
fun Socket.send(text: String) = send(text.toByteArray(Charsets.ISO_8859_1))

/** Writes [bytes] as they are. */
fun Socket.send(bytes: ByteArray) = getOutputStream().run {
    write(bytes)
    flush()
}

/** The TLS side of a server with a self-signed certificate that names [name] and nothing else. */
private fun serverTls(name: String): SSLContext {
    val pair = newEcKeyPair()
    val subject = X500Name("CN=$name")
    val certificate = JcaX509CertificateConverter().getCertificate(
        JcaX509v3CertificateBuilder(subject, BigInteger.ONE, Date(), Date(System.currentTimeMillis() + 3_600_000), subject, pair.public)
            .addExtension(Extension.subjectAlternativeName, false, GeneralNames(GeneralName(GeneralName.dNSName, name)))
            .build(JcaContentSignerBuilder("SHA256withECDSA").build(pair.private)),
    )
    val store = KeyStore.getInstance("PKCS12").apply {
        load(null)
        setKeyEntry("k", pair.private, CharArray(0), arrayOf(certificate))
    }
    val keys = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply { init(store, CharArray(0)) }
    return SSLContext.getInstance("TLS").apply { init(keys.keyManagers, null, null) }
}
