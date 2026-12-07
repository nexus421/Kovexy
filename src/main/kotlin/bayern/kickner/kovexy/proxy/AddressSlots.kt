package bayern.kickner.kovexy.proxy

import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger

/**
 * Places for things a visitor holds open (WebSockets, forwarded requests), in total and per address key
 * ([bayern.kickner.kovexy.access.addressKey]). Taken before the work starts, so parallel requests cannot get past the
 * limits.
 *
 * @param total Places in total, `0` is no limit.
 * @param perKey Places per address key.
 */
internal class AddressSlots(private val total: Int, private val perKey: Int) {
    private val takenTotal = AtomicInteger()
    private val takenBy = ConcurrentHashMap<String, Int>()

    /** Places taken right now, for tests. */
    val taken: Int get() = takenTotal.get()

    /**
     * Takes a place in total and one of [key], `false` if one is full. A `null` key only counts in total. Every `true`
     * needs a [release] with the same key.
     */
    fun reserve(key: String?): Boolean {
        if (takenTotal.incrementAndGet().let { total > 0 && it > total }) {
            takenTotal.decrementAndGet()
            return false
        }
        if (key == null) return true
        var taken = true
        takenBy.compute(key) { _, count ->
            val next = (count ?: 0) + 1
            if (next > perKey) count.also { taken = false } else next
        }
        if (taken.not()) takenTotal.decrementAndGet()
        return taken
    }

    /** Gives back a place taken with [reserve]. */
    fun release(key: String?) {
        takenTotal.decrementAndGet()
        if (key != null) takenBy.compute(key) { _, count -> count?.minus(1)?.takeIf { it > 0 } }
    }
}
