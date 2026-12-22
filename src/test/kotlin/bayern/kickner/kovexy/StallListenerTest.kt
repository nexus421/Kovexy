package bayern.kickner.kovexy

import bayern.kickner.kovexy.proxy.WaitWithoutIdleTimeout.Activity
import bayern.kickner.kovexy.proxy.WaitWithoutIdleTimeout.StallListener
import org.eclipse.jetty.http2.api.Stream
import org.eclipse.jetty.util.Promise
import java.lang.reflect.Modifier
import java.lang.reflect.Proxy
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import kotlin.concurrent.thread
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** What happens when the idle timeout of an HTTP/2 stream fires, without the timing of a real connection. */
class StallListenerTest {
    private val calls = mutableListOf<String>()
    private val answers = mutableListOf<Boolean>()
    private val promise = Promise.from<Boolean>({ answers += it }, { throw it })

    private fun <T> fake(type: Class<T>, answer: (name: String, arguments: Array<Any?>) -> Any?): T =
        type.cast(Proxy.newProxyInstance(type.classLoader, arrayOf(type)) { _, method, arguments -> answer(method.name, arguments ?: emptyArray()) })

    private fun stream(idleTimeout: Long): Stream = fake(Stream::class.java) { name, _ -> if (name == "getIdleTimeout") idleTimeout else null }

    @Suppress("UNCHECKED_CAST")
    private val jetty: Stream.Listener = fake(Stream.Listener::class.java) { name, arguments ->
        calls += "$name/${arguments.size}"
        if (name == "onIdleTimeout") (arguments[2] as Promise<Boolean>).succeeded(true)
        null
    }

    @Test
    fun aWriteThatHasJustBegunIsNoStall() {
        val activity = Activity().apply { touch() }
        StallListener(jetty, activity).onIdleTimeout(stream(60_000), TimeoutException(), promise)
        assertEquals(listOf(false), answers, "the stream has not timed out")
        assertEquals(emptyList(), calls, "Jetty would fail the write")
    }

    @Test
    fun aWriteAsOldAsThePeriodIsLeftToJetty() {
        val activity = Activity().apply { touch() }
        Thread.sleep(60)
        StallListener(jetty, activity).onIdleTimeout(stream(50), TimeoutException(), promise)
        assertEquals(listOf(true), answers)
        assertEquals(listOf("onIdleTimeout/3"), calls)
    }

    /** Between the check and Jetty's look at the pending write no write may begin, else it is cut after all. */
    @Test
    fun aWriteThatBeginsDuringTheTimeoutWaitsForIt() {
        val activity = Activity()
        Thread.sleep(60)
        val begun = CountDownLatch(1)
        var begunMeanwhile = true
        val slow = fake(Stream.Listener::class.java) { _, _ ->
            thread { activity.touch(); begun.countDown() }
            begunMeanwhile = begun.await(300, TimeUnit.MILLISECONDS)
            null
        }
        StallListener(slow, activity).onIdleTimeout(stream(50), TimeoutException(), promise)
        assertFalse(begunMeanwhile, "the write began while Jetty handled the timeout")
        assertTrue(begun.await(5, TimeUnit.SECONDS), "and goes on afterwards")
    }

    /** A callback Jetty adds in a later version must not get lost here. */
    @Test
    fun everyOtherCallbackReachesJetty() {
        val listener = StallListener(jetty, Activity().apply { touch() })
        val callbacks = Stream.Listener::class.java.methods.filter { Modifier.isStatic(it.modifiers).not() && it.name != "onIdleTimeout" }
        assertTrue(callbacks.size >= 9, "callbacks: ${callbacks.map { it.name }}")
        callbacks.forEach { method ->
            val own = StallListener::class.java.declaredMethods.any { it.name == method.name && it.parameterTypes.contentEquals(method.parameterTypes) }
            assertTrue(own, "not passed on: $method")
        }
        listener.onClosed(stream(50))
        listener.onDataAvailable(stream(50), true)
        assertEquals(listOf("onClosed/1", "onDataAvailable/2"), calls)
    }
}
