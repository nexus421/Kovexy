package bayern.kickner.kovexy.proxy

import org.eclipse.jetty.http.HttpException
import org.eclipse.jetty.http.HttpFields
import org.eclipse.jetty.http.HttpStatus
import org.eclipse.jetty.server.Handler
import org.eclipse.jetty.server.Request
import org.eclipse.jetty.server.Response
import org.eclipse.jetty.util.Callback
import java.nio.ByteBuffer
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong

/**
 * Names the answer of a request for [CutAnswers.cut]. Set by [CutAnswers] on every request, a value the visitor sends
 * is replaced. Never forwarded to a backend.
 */
const val ANSWER_ID_HEADER = "X-Kovexy-Answer"

/**
 * Lets the proxy end an answer as cut off. Ktor ends every answer properly, also one whose source failed half way: the
 * visitor would take half a download without `Content-Length` for the whole one. After [cut] nothing more is written
 * and Jetty fails the exchange, which closes an HTTP/1.1 connection without the last chunk and resets an HTTP/2 stream.
 * If nothing was sent yet the visitor gets a 502.
 *
 * Ktor does not hand out Jetty's response, only the request headers reach the proxy code. So the answer is found by an
 * id in [ANSWER_ID_HEADER].
 */
internal class CutAnswers(handler: Handler) : Handler.Wrapper(handler) {
    override fun handle(request: Request, response: Response, callback: Callback): Boolean {
        val id = ids.incrementAndGet().toString()
        val answer = Answer(request, response)
        running[id] = answer
        val end = object : Callback {
            override fun succeeded() {
                running.remove(id)
                if (answer.isCut) callback.failed(cutOff()) else callback.succeeded()
            }

            override fun failed(x: Throwable) {
                running.remove(id)
                callback.failed(if (answer.isCut) cutOff() else x)
            }

            override fun getInvocationType() = callback.invocationType
        }
        return try {
            super.handle(WithId(request, id), answer, end).also { if (it.not()) running.remove(id) }
        } catch (e: Throwable) {
            running.remove(id)
            throw e
        }
    }

    private class WithId(request: Request, id: String) : Request.Wrapper(request) {
        private val fields: HttpFields = HttpFields.build(request.headers).put(ANSWER_ID_HEADER, id).asImmutable()

        override fun getHeaders(): HttpFields = fields
    }

    /** Refuses every write once it is cut. */
    private class Answer(request: Request, response: Response) : Response.Wrapper(request, response) {
        private var started = false

        @Volatile
        var isCut = false
            private set

        /** Cuts the answer, returns whether a part of it was sent before. */
        @Synchronized
        fun cut(): Boolean {
            isCut = true
            return started
        }

        @Synchronized
        private fun mayWrite(): Boolean {
            if (isCut) return false
            started = true
            return true
        }

        override fun write(last: Boolean, byteBuffer: ByteBuffer?, callback: Callback) {
            if (mayWrite()) super.write(last, byteBuffer, callback) else callback.failed(cutOff())
        }
    }

    companion object {
        private val ids = AtomicLong()
        private val running = ConcurrentHashMap<String, Answer>()

        /** Answers that have not ended, for tests. */
        internal val runningCount: Int get() = running.size

        /**
         * Cuts the answer named [id] ([ANSWER_ID_HEADER] of the request).
         *
         * @return Whether a part of it was sent before. If not, the visitor gets a 502.
         */
        fun cut(id: String?): Boolean = id?.let { running[it] }?.cut() ?: true

        private fun cutOff(): Throwable = HttpException.RuntimeException(HttpStatus.BAD_GATEWAY_502, "answer cut off")
    }
}
