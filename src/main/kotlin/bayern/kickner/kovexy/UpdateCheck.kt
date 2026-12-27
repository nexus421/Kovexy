package bayern.kickner.kovexy

import bayern.kickner.klogger.KLogger
import bayern.kickner.klogger.staticLog
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

private const val TAG = "UpdateCheck"

/** GitHub's answer for the newest published release of Kovexy. */
private const val LATEST_RELEASE_API = "https://api.github.com/repos/nexus421/Kovexy/releases/latest"

/** Release pages of Kovexy, a release is at `$RELEASES_URL/tag/v1.2.3`. */
const val RELEASES_URL = "https://github.com/nexus421/Kovexy/releases"

/** Minimum time between two questions to GitHub, failed ones included. */
const val UPDATE_CHECK_INTERVAL_MILLIS = 60L * 60 * 1000

/**
 * Upper bound for GitHub's answer. A release with its notes is a few KiB, GitHub allows 125000 characters of notes.
 * Like everything read from outside, the answer is capped so it cannot exhaust the heap.
 */
const val MAX_RELEASE_ANSWER_BYTES = 1024 * 1024

private val releaseTag = """v(\d{1,9})\.(\d{1,9})\.(\d{1,9})""".toRegex()
private val plainVersion = """(\d{1,9})\.(\d{1,9})\.(\d{1,9})""".toRegex()
private val releaseJson = Json { ignoreUnknownKeys = true }

@Serializable
private data class Release(@SerialName("tag_name") val tagName: String)

/**
 * The version of a release tag, `v1.2.3` becomes `1.2.3`.
 *
 * @return `null` for anything else, so nothing else from GitHub's answer ever reaches a page or a link.
 */
fun releaseVersion(tag: String): String? = releaseTag.matchEntire(tag)?.let { tag.removePrefix("v") }

/**
 * Whether [candidate] is a later version than [current], both plain `major.minor.patch`.
 *
 * @return `false` if either is no plain version, for example a build with a suffix.
 */
fun isNewerVersion(candidate: String, current: String): Boolean {
    val new = plainVersion.matchEntire(candidate)?.groupValues?.drop(1)?.map { it.toLong() } ?: return false
    val old = plainVersion.matchEntire(current)?.groupValues?.drop(1)?.map { it.toLong() } ?: return false
    val firstDifference = new.zip(old).firstOrNull { (a, b) -> a != b } ?: return false
    return firstDifference.first > firstDifference.second
}

/** The release version from GitHub's JSON answer, see [releaseVersion]. @return `null` if it has no valid `tag_name`. */
private fun latestReleaseOf(answer: String): String? {
    val release = runCatching { releaseJson.decodeFromString<Release>(answer) }.getOrNull()
    return release?.let { releaseVersion(it.tagName) }
}

/**
 * Asks GitHub for the newest published release, at most 10 seconds. An answer over [MAX_RELEASE_ANSWER_BYTES] is cut and
 * then no valid release.
 *
 * @param url Only tests change it.
 * @return the version, or `null` if GitHub answered with anything but a valid release (404 without releases, 403
 *   or 429 when the rate limit of 60 requests per hour and address is used up).
 * @throws OutgoingException if GitHub cannot be reached.
 */
suspend fun fetchLatestRelease(url: String = LATEST_RELEASE_API): String? {
    val answer = sendOutgoing(OutgoingRequest(url, headers = mapOf("Accept" to "application/vnd.github+json")), MAX_RELEASE_ANSWER_BYTES)
    return if (answer.status == 200) latestReleaseOf(answer.body) else null
}

/**
 * Tells whether a newer Kovexy release exists. There is no timer: a page shown to a logged in user calls
 * [checkIfDue], which asks GitHub in the background if the last question is at least
 * [UPDATE_CHECK_INTERVAL_MILLIS] ago. Nobody using Kovexy means no questions. Nothing is ever downloaded, only the
 * version number is read.
 *
 * Only while the setting [bayern.kickner.kovexy.config.KovexyConfig.updateCheck] is on.
 *
 * @param enabledSetting Reads the setting.
 * @param clock Unix milliseconds.
 * @param current The running version, [BuildConfig.VERSION].
 * @param fetchLatest Asks GitHub, see [fetchLatestRelease]. Tests replace it.
 */
class UpdateCheck(
    private val enabledSetting: () -> Boolean,
    private val clock: () -> Long,
    private val current: String = BuildConfig.VERSION,
    private val fetchLatest: suspend () -> String?,
) {
    /** Newest release GitHub named, `null` before the first successful answer. */
    @Volatile
    var latest: String? = null
        private set

    /** Unix milliseconds of the last question to GitHub, `null` before the first. */
    @Volatile
    var lastAttempt: Long? = null
        private set

    /** Whether the update check is on. */
    val enabled: Boolean get() = enabledSetting()

    /**
     * Asks GitHub in [scope] if the check is on and the last question is at least [UPDATE_CHECK_INTERVAL_MILLIS]
     * ago. Returns at once, the answer shows from the next page on. A failure waits the same hour, so an
     * unreachable GitHub is not asked on every page.
     *
     * @return the running question, `null` if none was due.
     */
    fun checkIfDue(scope: CoroutineScope): Job? {
        if (enabled.not()) return null
        val now = clock()
        synchronized(this) {
            val last = lastAttempt
            if (last != null && now - last < UPDATE_CHECK_INTERVAL_MILLIS) return null
            lastAttempt = now
        }
        return scope.launch(Dispatchers.IO) {
            runCatching { fetchLatest() }
                .onSuccess { version -> if (version != null) latest = version }
                .onFailure { staticLog(KLogger.Level.DEBUG, TAG) { "Update check failed: ${it.message}" } }
        }
    }

    /** The newer release to show, `null` if there is none or the check is off. */
    fun available(): String? = latest?.takeIf { enabled && isNewerVersion(it, current) }
}
