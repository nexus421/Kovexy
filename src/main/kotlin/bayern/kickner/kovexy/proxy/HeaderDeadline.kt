package bayern.kickner.kovexy.proxy

import org.eclipse.jetty.alpn.server.ALPNServerConnection
import org.eclipse.jetty.io.Connection
import org.eclipse.jetty.server.Handler
import org.eclipse.jetty.server.Request
import org.eclipse.jetty.server.Response
import org.eclipse.jetty.server.internal.HttpConnection
import org.eclipse.jetty.util.Callback
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlin.time.Duration.Companion.seconds

/** Time a visitor has for a complete request header, like nginx's `client_header_timeout` (decided on 05.12.2026). */
val HEADER_TIMEOUT = 60.seconds

/** How often [HeaderDeadline] looks for connections past their deadline. */
private const val SWEEP_INTERVAL_MILLIS = 250L

/**
 * Closes an HTTP/1.1 connection on a proxy port whose next request header is not complete within [timeoutMillis]:
 * counted from the moment the connection opened (TLS handshake and ALPN included) and again from the end of every
 * response. Before 05.12.2026 only the idle timeout limited such a connection, and every single byte reset it, so a
 * visitor that sent one header line every few seconds held it for ever (Slowloris, review of 03.12.2026, S1).
 *
 * A connection is never cut while a request is being handled: long downloads, server-sent events and upgraded
 * WebSockets are not touched. A kept-alive connection without a next request closes after the deadline too, like
 * nginx's `keepalive_timeout`. HTTP/2 connections are left to Jetty's own stream timeouts.
 *
 * It is added to the proxy connectors and wraps the handler before the server starts (no bean is added to a running
 * server). [timeoutMillis] may change at any time, tests shorten it.
 */
class HeaderDeadline : Connection.Listener {
    /** The deadline in milliseconds, [HEADER_TIMEOUT] unless a test shortens it. */
    @Volatile
    internal var timeoutMillis: Long = HEADER_TIMEOUT.inWholeMilliseconds

    /** Requests running on a connection and the time its next header must be complete by. */
    private class State(@Volatile var deadline: Long) {
        val running = AtomicInteger()
    }

    private val watched = ConcurrentHashMap<Connection, State>()
    private val timer = Executors.newSingleThreadScheduledExecutor { r -> Thread(r, "header-deadline").apply { isDaemon = true } }

    init {
        timer.scheduleWithFixedDelay(::sweep, SWEEP_INTERVAL_MILLIS, SWEEP_INTERVAL_MILLIS, TimeUnit.MILLISECONDS)
    }

    override fun onOpened(connection: Connection) {
        // HTTP/1.1, and ALPN while the protocol is chosen. The TLS layer below lives as long as the whole connection.
        if (connection is HttpConnection || connection is ALPNServerConnection) watched[connection] = State(now() + timeoutMillis)
    }

    override fun onClosed(connection: Connection) {
        watched.remove(connection)
    }

    /** Wraps [handler]: a request that reaches it has its header complete, its connection waits until the response ends. */
    fun wrap(handler: Handler): Handler = object : Handler.Wrapper(handler) {
        override fun handle(request: Request, response: Response, callback: Callback): Boolean {
            val state = watched[request.connectionMetaData.connection] ?: return super.handle(request, response, callback)
            state.running.incrementAndGet()
            val once = AtomicBoolean(false)
            val finish = { if (once.compareAndSet(false, true)) finished(state) }
            // Counted down before Jetty gets the result, so the next request on the connection always counts up after it
            val ended = Callback.from(finish, callback)
            val handled = runCatching { super.handle(request, response, ended) }
            // Not handled or thrown: Jetty answers itself and never calls ended
            if (handled.getOrDefault(false).not()) finish()
            return handled.getOrThrow()
        }
    }

    private fun finished(state: State) {
        state.deadline = now() + timeoutMillis
        state.running.decrementAndGet()
    }

    private fun sweep() {
        val now = now()
        watched.forEach { (connection, state) ->
            if (state.running.get() == 0 && now > state.deadline) {
                watched.remove(connection)
                runCatching { connection.close() }
            }
        }
    }

    /** Stops the timer, for the shutdown. */
    fun close() {
        timer.shutdownNow()
    }

    private fun now(): Long = System.nanoTime() / 1_000_000
}
