package bayern.kickner.kovexy.proxy

import bayern.kickner.klogger.KLogger
import bayern.kickner.klogger.staticLog
import bayern.kickner.kovexy.config.BackendConfig
import bayern.kickner.kovexy.config.HostPort
import bayern.kickner.kovexy.config.WebhookEvent
import bayern.kickner.kovexy.notify.Event
import bayern.kickner.kovexy.notify.EventSink
import java.util.concurrent.ConcurrentHashMap

private const val TAG = "Backends"

/**
 * Runtime state of one backend. Survives config changes as long as the backend keeps its name, address and TLS
 * setting. Kovexy always sends requests to the backend, even when it is marked down, so a restarting backend does
 * not lead to an error page of Kovexy. The health state is shown on the status page and reported as webhook event.
 *
 * @property address Parsed address.
 */
class Backend(val address: HostPort, config: BackendConfig) {
    /** Settings of the current config version. */
    @Volatile
    var config: BackendConfig = config
        internal set

    /** Name of the backend, referenced by targets. */
    val name: String get() = config.name

    /** Whether the backend is considered up. Starts up, like Caddy and Zoraxy. */
    @Volatile
    var healthy: Boolean = true
        private set

    /** Unix milliseconds of the last change of [healthy], `null` before the first. */
    @Volatile
    var changedAt: Long? = null
        private set

    /** Reason of the last failure, `null` while healthy. */
    @Volatile
    var lastError: String? = null
        private set

    /**
     * Records a health result. A change of state is logged and reported as webhook event.
     *
     * @return whether the state changed.
     */
    fun markHealth(up: Boolean, reason: String?, now: Long, events: EventSink): Boolean {
        synchronized(this) {
            if (up == healthy) {
                if (up.not()) lastError = reason
                return false
            }
            healthy = up
            changedAt = now
            lastError = if (up) null else reason
        }
        if (up) {
            staticLog(KLogger.Level.INFO, TAG) { "Backend \"$name\" ($address) is up again" }
            events.emit(Event(WebhookEvent.BACKEND_UP, "Backend \"$name\" is up again", "Backend \"$name\" ($address) answers again.", time = now, item = name))
        } else {
            staticLog(KLogger.Level.WARN, TAG) { "Backend \"$name\" ($address) is down: $reason" }
            events.emit(Event(WebhookEvent.BACKEND_DOWN, "Backend \"$name\" is down", "Backend \"$name\" ($address) is down: $reason", time = now, item = name))
        }
        return true
    }
}

/**
 * All backends. Health state is kept across config changes for every backend whose name, address and TLS setting stay
 * the same, a changed or new backend starts as up.
 */
class BackendPool {
    private val states = ConcurrentHashMap<String, Backend>()

    @Volatile
    private var backends: Map<String, Backend> = emptyMap()

    /** Takes the backends of a new config version. */
    fun reconcile(configs: List<BackendConfig>) {
        val keep = mutableSetOf<String>()
        backends = configs.mapNotNull { config ->
            val address = HostPort.parse(config.address) ?: return@mapNotNull null
            val key = "${config.name}|${config.address}|${config.tls}"
            keep += key
            config.name to states.getOrPut(key) { Backend(address, config) }.also { it.config = config }
        }.toMap()
        states.keys.retainAll(keep)
    }

    /** The backend named [name] of the current config version. */
    fun backend(name: String): Backend? = backends[name]

    /** Every backend of the current config version, by name. */
    fun all(): List<Backend> = backends.values.sortedBy { it.name }
}
