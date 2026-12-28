package bayern.kickner.kovexy.access

import bayern.kickner.klogger.KLogger
import bayern.kickner.klogger.staticLog
import bayern.kickner.kovexy.audit.SecurityEventType
import bayern.kickner.kovexy.audit.SecurityEvents
import bayern.kickner.kovexy.config.WebhookEvent
import bayern.kickner.kovexy.formatTimestamp
import bayern.kickner.kovexy.notify.Event
import bayern.kickner.kovexy.notify.EventSink
import bayern.kickner.kovexy.stats.BanTable
import bayern.kickner.kovexy.stats.Storage
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import org.jetbrains.exposed.v1.core.SortOrder
import org.jetbrains.exposed.v1.core.eq
import org.jetbrains.exposed.v1.core.less
import org.jetbrains.exposed.v1.jdbc.deleteWhere
import org.jetbrains.exposed.v1.jdbc.selectAll
import org.jetbrains.exposed.v1.jdbc.upsert
import java.net.InetAddress
import java.util.concurrent.ConcurrentHashMap
import kotlin.time.Duration

private const val TAG = "Bans"

/**
 * Active bans at most. Every new address (IPv6 per /64) is one, and a /48 alone holds 65536 of them. Above it a trap
 * path is only refused, so memory, the database queue, the start and the security page stay bounded.
 */
const val MAX_BANS = 10_000

/**
 * An active ban.
 *
 * @property key The address, for IPv6 the /64 prefix.
 * @property reason Why, e.g. the trap path.
 * @property domain The domain whose trap fired.
 * @property createdAt Unix milliseconds.
 * @property expiresAt Unix milliseconds.
 */
data class Ban(val key: String, val reason: String, val domain: String, val createdAt: Long, val expiresAt: Long)

/**
 * Bans from trap paths. They are checked first for every proxy request (concept section 3.3, step 2), for all
 * domains. Stored in SQLite so they survive a restart, kept in memory for the check, removed automatically when they
 * expire.
 *
 * @param clock Unix milliseconds.
 * @param maxBans Upper bound of active bans, [MAX_BANS] except in tests.
 * @param onBan Called with the ban key of every new ban, to end what the address already has open.
 */
class BanStore(
    private val storage: Storage,
    private val events: EventSink,
    private val security: SecurityEvents,
    private val clock: () -> Long = System::currentTimeMillis,
    private val maxBans: Int = MAX_BANS,
    private val onBan: (String) -> Unit = {},
) {
    private val active = ConcurrentHashMap<String, Ban>()

    /** Number of active bans, expired ones not yet removed included. */
    val count: Int get() = active.size

    /** Unix milliseconds of the last warning about a full ban list. */
    @Volatile
    private var fullWarnedAt = 0L

    /** Database writes, one after the other in their order, so the proxy path never waits for SQLite. */
    private val writes = CoroutineScope(SupervisorJob() + Dispatchers.IO.limitedParallelism(1))

    init {
        reload()
    }

    /**
     * Loads the bans from the database, at start and after a restored backup. Expired rows are deleted first, then at
     * most [maxBans] of the newest are loaded, so a flood of stored bans cannot stop the start.
     */
    fun reload() {
        val now = clock()
        val stored = storage.tx {
            BanTable.deleteWhere { expiresAt less now }
            BanTable.selectAll().orderBy(BanTable.createdAt, SortOrder.DESC).limit(maxBans).associate { row ->
                row[BanTable.key] to Ban(row[BanTable.key], row[BanTable.reason], row[BanTable.domain], row[BanTable.createdAt], row[BanTable.expiresAt])
            }
        }
        active.keys.retainAll(stored.keys)
        active.putAll(stored)
    }

    /** The active ban of [address], `null` if it may pass. An expired ban is removed on the way. */
    fun banOf(address: InetAddress): Ban? {
        if (active.isEmpty()) return null
        val ban = active[addressKey(address)] ?: return null
        if (ban.expiresAt <= clock()) {
            expire(ban)
            return null
        }
        return ban
    }

    /**
     * Bans [address] for [duration], or extends an existing ban.
     *
     * @return `false` when the list holds [maxBans] already and [address] is not on it, nothing is banned then.
     */
    fun ban(address: InetAddress, duration: Duration, reason: String, domain: String): Boolean {
        val now = clock()
        val key = addressKey(address)
        if (active.containsKey(key).not() && active.size >= maxBans) {
            active.values.filter { it.expiresAt <= now }.forEach(::expire)
            if (active.size >= maxBans) {
                if (now - fullWarnedAt > 60_000) {
                    fullWarnedAt = now
                    staticLog(KLogger.Level.WARN, TAG) { "The ban list is full ($maxBans), trap paths only refuse until bans expire" }
                }
                return false
            }
        }
        val ban = Ban(key, reason.take(300), domain.take(253), now, now + duration.inWholeMilliseconds)
        val isNew = active.put(key, ban) == null
        writes.launch {
            runCatching {
                storage.tx {
                    BanTable.upsert {
                        it[BanTable.key] = key
                        it[BanTable.reason] = ban.reason
                        it[BanTable.domain] = ban.domain
                        it[createdAt] = ban.createdAt
                        it[expiresAt] = ban.expiresAt
                    }
                }
            }.onFailure { staticLog(KLogger.Level.ERROR, TAG) { "Cannot store the ban of $key: ${it.message}" } }
        }
        if (isNew.not()) return true
        onBan(key)
        staticLog(KLogger.Level.WARN, TAG) { "Banned $key until ${formatTimestamp(ban.expiresAt)}: $reason" }
        security.record(SecurityEventType.IP_BANNED, key, domain, reason)
        events.emit(Event(WebhookEvent.IP_BANNED, "IP $key banned", "$key was banned until ${formatTimestamp(ban.expiresAt)}: $reason", domain, now, item = key))
        return true
    }

    /** Lifts the ban of [key] before it expires. @return whether there was one. */
    fun lift(key: String): Boolean {
        val ban = active.remove(key) ?: return false
        delete(key)
        security.record(SecurityEventType.BAN_ENDED, key, ban.domain, "lifted by hand")
        return true
    }

    /** The [limit] newest active bans, newest first. */
    fun list(limit: Int = Int.MAX_VALUE): List<Ban> {
        val now = clock()
        active.values.filter { it.expiresAt <= now }.forEach(::expire)
        return active.values.sortedByDescending { it.createdAt }.take(limit)
    }

    /** Removes expired bans, called regularly. */
    fun purgeExpired() {
        val now = clock()
        active.values.filter { it.expiresAt <= now }.forEach(::expire)
        storage.tx { BanTable.deleteWhere { expiresAt less now } }
    }

    /** Without this row gone, a ban lifted by hand comes back with the next start. */
    private fun delete(key: String) {
        writes.launch {
            runCatching { storage.tx { BanTable.deleteWhere { BanTable.key eq key } } }
                .onFailure { staticLog(KLogger.Level.ERROR, TAG) { "Cannot remove the ban of $key from the database: ${it.message}" } }
        }
    }

    private fun expire(ban: Ban) {
        if (active.remove(ban.key, ban).not()) return
        delete(ban.key)
        security.record(SecurityEventType.BAN_ENDED, ban.key, ban.domain, "expired")
    }
}
