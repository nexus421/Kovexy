package bayern.kickner.kovexy.proxy

import io.ktor.http.HttpStatusCode
import io.ktor.websocket.CloseReason
import io.ktor.websocket.Frame
import io.ktor.websocket.FrameType
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.future.await
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withTimeoutOrNull
import org.eclipse.jetty.client.HttpUpgrader
import org.eclipse.jetty.client.Request
import org.eclipse.jetty.client.Response
import org.eclipse.jetty.http.HttpVersion
import org.eclipse.jetty.io.EndPoint
import org.eclipse.jetty.util.BufferUtil
import org.eclipse.jetty.util.Callback
import org.eclipse.jetty.websocket.core.CloseStatus
import org.eclipse.jetty.websocket.core.Configuration.ConfigurationCustomizer
import org.eclipse.jetty.websocket.core.CoreSession
import org.eclipse.jetty.websocket.core.FrameHandler
import org.eclipse.jetty.websocket.core.OpCode
import org.eclipse.jetty.websocket.core.client.CoreClientUpgradeRequest
import org.eclipse.jetty.websocket.core.client.UpgradeListener
import org.eclipse.jetty.websocket.core.client.WebSocketCoreClient
import org.eclipse.jetty.websocket.core.exception.ProtocolException
import org.eclipse.jetty.websocket.core.exception.UpgradeException
import java.net.URI
import java.nio.ByteBuffer
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicReference
import kotlin.coroutines.resumeWithException
import kotlin.time.Duration

private typealias JettyFrame = org.eclipse.jetty.websocket.core.Frame

/**
 * The backend answered the WebSocket handshake with [status] instead of `101`. The visitor gets the same status, so
 * an app sees the real reason (for example 403 when not logged in).
 */
class WebSocketRefusedException(val status: HttpStatusCode) : Exception("Backend refused the WebSocket with $status")

/** Headers the WebSocket client creates itself for the handshake with the backend. */
private val HANDSHAKE_HEADERS = setOf(
    "sec-websocket-key", "sec-websocket-version", "sec-websocket-extensions", "sec-websocket-accept", "host",
    "content-length", "content-type",
)

/**
 * An open WebSocket to a backend. Frames pass as they came: pings and close frames are not answered here, parts of a
 * message are not joined. One coroutine reads and any number may write. Whoever opened it has to [abort] it.
 */
class BackendWebSocket internal constructor() {
    private lateinit var session: CoreSession

    /** Holds one frame at most, [receive] asks Jetty for each. */
    private val incoming = Channel<Frame>(Channel.UNLIMITED)

    /** Tells Jetty that the backend's close frame is dealt with, it then answers it unless [send] already did. */
    private val closeReceived = AtomicReference<Callback?>()

    /** Kind of the message from the backend whose last part is still to come. Ktor has no kind for a later part. */
    private var incomingMessage: FrameType? = null

    /** Whether the last part of a message to the backend is still to come. */
    private var outgoingMessageOpen = false

    /** Subprotocol the backend chose, `null` if none. */
    val protocol: String? get() = session.negotiatedSubProtocol

    /**
     * The next frame, `null` once the backend ended the connection. The backend is only read while somebody waits here,
     * so a slow visitor slows the backend down instead of filling the memory.
     */
    suspend fun receive(): Frame? {
        session.demand()
        return incoming.receiveCatching().getOrThrowUnlessClosed()
    }

    /**
     * Returns once [frame] is written.
     *
     * @throws ProtocolException for a frame no side may send. Jetty would log it with its payload.
     */
    suspend fun send(frame: Frame) {
        if (frame.rsv1 || frame.rsv2 || frame.rsv3) throw ProtocolException("Frame for an extension nobody agreed on")
        val opCode = if (frame.frameType.controlFrame) frame.frameType.opcode.toByte() else {
            val first = outgoingMessageOpen.not()
            outgoingMessageOpen = frame.fin.not()
            if (first) frame.frameType.opcode.toByte() else OpCode.CONTINUATION
        }
        val payload = ByteBuffer.wrap(frame.data)
        val out = if (frame is Frame.Close) CloseFrame(payload) else JettyFrame(opCode, frame.fin, payload)
        suspendCancellableCoroutine { cont ->
            session.sendFrame(out, Callback.from({ cont.resumeWith(Result.success(Unit)) }, cont::resumeWithException), false)
        }
        if (frame is Frame.Close) closeReceived.getAndSet(null)?.succeeded()
    }

    /** Sends a close frame with [reason]. */
    suspend fun close(reason: CloseReason) = send(Frame.Close(reason))

    /** Ends the connection at once, also while a write hangs. Does nothing if it is closed. */
    fun abort() {
        if (::session.isInitialized.not()) return
        closeReceived.getAndSet(null)?.succeeded()
        session.abort()
    }

    /** Jetty's side: takes over what arrives. */
    internal val handler = object : FrameHandler {
        override fun onOpen(coreSession: CoreSession, callback: Callback) {
            session = coreSession
            callback.succeeded()
        }

        override fun onFrame(frame: JettyFrame, callback: Callback) {
            val type = if (frame.opCode == OpCode.CONTINUATION) incomingMessage!! else FrameType[frame.opCode.toInt()]!!
            if (type.controlFrame.not()) incomingMessage = type.takeUnless { frame.isFin }
            // A copy, the buffer goes back to Jetty's pool with the callback
            val payload = BufferUtil.toArray(frame.payload) ?: ByteArray(0)
            if (type == FrameType.CLOSE) closeReceived.set(callback) else callback.succeeded()
            incoming.trySend(Frame.byType(frame.isFin, type, payload, rsv1 = false, rsv2 = false, rsv3 = false))
        }

        override fun onError(cause: Throwable, callback: Callback) {
            incoming.close(cause)
            callback.succeeded()
        }

        override fun onClosed(closeStatus: CloseStatus, callback: Callback) {
            incoming.close()
            callback.succeeded()
        }
    }

    /**
     * A close frame that passes any valid code on and lets Jetty wait for the backend's answer. For most codes, 1001 of
     * a closed browser tab among them, Jetty would end the connection right after the frame, and the visitor would
     * never get the answer.
     *
     * @throws ProtocolException if [payload] is no valid close payload.
     */
    private class CloseFrame(payload: ByteBuffer) : JettyFrame(OpCode.CLOSE, payload), CloseStatus.Supplier {
        private val status = CloseStatus.getCloseStatus(JettyFrame(OpCode.CLOSE, payload.slice())).let {
            object : CloseStatus(it.code, it.reason) {
                override fun isAbnormal(): Boolean = false
            }
        }

        override fun getCloseStatus(): CloseStatus = status
    }
}

/**
 * Opens a WebSocket to a backend.
 *
 * @param url `ws://` or `wss://` URL of the backend.
 * @param headers Request headers, those of the handshake itself and hop-by-hop headers are left out.
 * @param hostHeader `Host` for the backend.
 * @param timeout Time for the whole handshake, zero is off.
 * @throws WebSocketRefusedException if the backend answered with another status than `101`.
 * @throws TimeoutException if the handshake took longer than [timeout].
 * @throws Exception from connecting, or if the answer is no valid handshake.
 */
internal suspend fun WebSocketCoreClient.open(url: String, headers: HeaderList, hostHeader: String, timeout: Duration): BackendWebSocket {
    val socket = BackendWebSocket()
    val request = object : CoreClientUpgradeRequest(this, URI(url)) {
        override fun getFrameHandler(): FrameHandler = socket.handler

        override fun newHttpUpgrader(version: HttpVersion): HttpUpgrader {
            val upgrader = super.newHttpUpgrader(version)
            return object : HttpUpgrader by upgrader {
                // Jetty leaves the connection open after a 101 that is no valid handshake
                override fun upgrade(response: Response, endPoint: EndPoint, callback: Callback) =
                    upgrader.upgrade(response, endPoint, Callback.from(callback::succeeded) { error ->
                        endPoint.close()
                        callback.failed(error)
                    })
            }
        }
    }
    request.headers { fields ->
        fields.put("Host", hostHeader)
        headers.entries.filter { it.first.lowercase() !in HANDSHAKE_HEADERS && it.first.lowercase() !in HOP_BY_HOP_HEADERS }
            .forEach { (name, value) -> fields.add(name, value) }
    }
    request.setConfiguration(ConfigurationCustomizer().apply {
        isAutoFragment = false
        maxFrameSize = MAX_WEBSOCKET_FRAME_BYTES
        // The visitor's side ends a WebSocket without traffic, see proxyWebSocket
        idleTimeout = java.time.Duration.ZERO
    })
    request.addListener(object : UpgradeListener {
        override fun onHandshakeRequest(request: Request) {
            // Without it the idle limit of the client would end a slow handshake
            request.idleTimeout(0, TimeUnit.MILLISECONDS)
            // A refusal counts at once, its body may be long or never end
            request.onResponseHeaders {
                val status = HttpStatusCode.fromValue(it.status)
                if (status != HttpStatusCode.SwitchingProtocols) it.abort(WebSocketRefusedException(status))
            }
        }
    })
    try {
        val opening = connect(request)
        // Not Jetty's limit for a request: after a handshake it is not taken down and holds the WebSocket until it is over
        val opened = if (timeout.isPositive()) withTimeoutOrNull(timeout) { opening.await() } else opening.await()
        if (opened == null) throw TimeoutException("No answer to the WebSocket handshake within $timeout")
        return socket
    } catch (e: UpgradeException) {
        throw e.cause ?: e
    } catch (e: Throwable) {
        // The visitor went away or the time was over just when the WebSocket opened, nobody else would close it
        socket.abort()
        throw e
    }
}
