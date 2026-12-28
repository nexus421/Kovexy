package bayern.kickner.kovexy.dyndns

import bayern.kickner.klogger.KLogger
import bayern.kickner.klogger.staticLog
import bayern.kickner.kovexy.OutgoingException
import bayern.kickner.kovexy.OutgoingRequest
import bayern.kickner.kovexy.ResultOf2
import bayern.kickner.kovexy.cleanText
import bayern.kickner.kovexy.config.IPV4_PLACEHOLDER
import bayern.kickner.kovexy.config.IPV6_PLACEHOLDER
import bayern.kickner.kovexy.config.KovexyConfig
import bayern.kickner.kovexy.config.WebhookEvent
import bayern.kickner.kovexy.config.uses
import bayern.kickner.kovexy.notify.Event
import bayern.kickner.kovexy.notify.EventSink
import bayern.kickner.kovexy.notify.jsonEscape
import bayern.kickner.kovexy.sendOutgoing
import io.ktor.http.HttpMethod
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.net.URI
import java.util.concurrent.ConcurrentHashMap
import kotlin.time.Duration
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds

private const val TAG = "DyndnsRequests"

/** Waits between the five attempts, just under eight minutes together (decided on 27.12.2026: it may be urgent). */
val REQUEST_PAUSES = listOf(10.seconds, 30.seconds, 2.minutes, 5.minutes)

/** Answers besides 5xx that may be another one soon: timeout, conflict with another change, locked, too many requests. */
private val PASSING_STATUSES = setOf(408, 409, 423, 429)

private val REQUEST_TIMEOUT = 15.seconds
private const val MAX_ANSWER_BYTES = 4096

/** Longest answer shown in the admin UI. */
private const val MAX_SHOWN_ANSWER = 300

/** What the target answered. @property text The start of the answer. */
class RequestAnswer(val status: Int, val text: String)

/** Sends [request] once. @throws OutgoingException if no complete answer came within [timeout]. */
suspend fun sendRequest(request: FilledRequest, timeout: Duration = REQUEST_TIMEOUT): RequestAnswer {
    val answer = sendOutgoing(OutgoingRequest(request.url, HttpMethod(request.method.name), request.headers, request.body.ifEmpty { null }), MAX_ANSWER_BYTES, timeout)
    return RequestAnswer(answer.status, answer.body)
}

/**
 * Sends the request of each DynDNS client ([bayern.kickner.kovexy.config.DyndnsClient.request]) after its address
 * changed. A round is up to five attempts ([REQUEST_PAUSES]), an answer that will not change by itself ends it at once.
 * [DyndnsStore] keeps what was delivered, so nothing is sent twice and an open round goes on after a restart. Each client
 * has at most one round, and never two requests on their way: the old address could arrive last.
 *
 * The allow lists do not depend on it, a failed request changes nothing there.
 *
 * @param scope Runs the rounds.
 * @param config The active config.
 * @param store The reported addresses and the state of the requests.
 * @param events Gets one event per address and request when Kovexy gives up.
 * @param clock Unix milliseconds.
 * @param send Sends one request, replaceable in tests.
 * @param pause Waits for the next attempt, replaceable in tests.
 */
class DyndnsRequests(
    private val scope: CoroutineScope,
    private val config: () -> KovexyConfig,
    private val store: DyndnsStore,
    private val events: EventSink,
    private val clock: () -> Long,
    private val send: suspend (FilledRequest) -> RequestAnswer = { sendRequest(it) },
    private val pause: suspend (Duration) -> Unit = { delay(it) },
) {
    /** The attempts for one address and request. @property once A single attempt by hand. @property notified See [RequestState.notified]. */
    private class Round(val tag: String, val once: Boolean, val notified: Boolean) {
        lateinit var job: Job
    }

    /** The running round of each client, guarded by this object. */
    private val rounds = HashMap<String, Round>()
    private val answers = ConcurrentHashMap<String, String>()

    /** After every report of [client], also one without a change: a request Kovexy gave up on gets a new round then. */
    fun reported(client: String) {
        begin(client, retryFailed = true)
    }

    /** After the start and every config change. What Kovexy gave up on stays, unless the request changed. */
    @Synchronized
    fun checkAll() {
        (config().dyndnsClients.map { it.name } + rounds.keys).distinct().forEach { begin(it, retryFailed = false) }
    }

    /**
     * Sends the request of [client] now, once and even if it was delivered already. Replaces a waiting round. The admin
     * sees the result, so a failure is no event.
     *
     * @return the state afterwards, `null` if there is no request or no address to send.
     */
    suspend fun sendNow(client: String): RequestState? {
        val round = begin(client, retryFailed = true, once = true)
        // What was delivered before says nothing about now
        if (round == null) return store.requestState(client)?.takeIf { it.status == RequestStatus.SKIPPED }
        round.job.join()
        return store.requestState(client)
    }

    /** What the target answered to the last request of [client] if it failed, cleaned and cut. Not kept over a restart. */
    fun lastAnswer(client: String): String? = answers[client]

    /** Starts a round for [name] if there is something to send. @return the round, `null` if nothing starts. */
    @Synchronized
    private fun begin(name: String, retryFailed: Boolean, once: Boolean = false): Round? {
        val client = config().dyndnsClients.firstOrNull { it.name == name }
        val request = client?.request
        val running = rounds[name]
        if (request == null) {
            end(name)
            store.setRequestState(name, null)
            answers.remove(name)
            return null
        }
        val last = store.requestState(name)
        val report = store.currentReport(client)
        if (report == null) {
            end(name)
            if (last?.status == RequestStatus.RETRYING || last?.status == RequestStatus.SKIPPED) store.setRequestState(name, null)
            return null
        }
        val filled = when (val result = fillRequest(request, report)) {
            is ResultOf2.Success -> result.value
            is ResultOf2.Failure -> {
                end(name)
                if (last?.status != RequestStatus.SKIPPED || last.detail != result.value) store.setRequestState(name, RequestState("", RequestStatus.SKIPPED, clock(), result.value))
                return null
            }
        }
        val tag = requestTag(filled)
        val known = last?.takeIf { it.tag == tag }
        if (once.not()) {
            if (running?.tag == tag && (running.once.not() || retryFailed.not())) return null
            if (running == null && (known?.status == RequestStatus.DELIVERED || known?.status == RequestStatus.FAILED && retryFailed.not())) return null
        }
        end(name)
        val round = Round(tag, once, known?.notified == true)
        rounds[name] = round
        store.setRequestState(name, RequestState(tag, RequestStatus.RETRYING, clock(), notified = round.notified))
        val addresses = listOfNotNull(report.plainIpv4.takeIf { request.uses(IPV4_PLACEHOLDER) }, report.plainIpv6.takeIf { request.uses(IPV6_PLACEHOLDER) }).joinToString(" and ")
        round.job = scope.launch {
            // Also when this round is replaced itself meanwhile, the next one waits for this one only
            withContext(NonCancellable) { running?.job?.join() }
            currentCoroutineContext().ensureActive()
            run(name, round, filled, request.token, addresses)
        }
        return round
    }

    /** Ends the running round of [name], its last answer no longer counts. */
    private fun end(name: String) {
        rounds.remove(name)?.job?.cancel()
    }

    private suspend fun run(name: String, round: Round, request: FilledRequest, token: String, addresses: String) {
        // A broken URL fails in [send] with a message without secrets, the exception from here would quote it
        val host = runCatching { URI(request.url).host }.getOrNull() ?: "its server"
        val attempts = if (round.once) 1 else REQUEST_PAUSES.size + 1
        for (attempt in 1..attempts) {
            val result = runCatching { send(request) }
            currentCoroutineContext().ensureActive()
            val answer = result.getOrNull()
            if (answer != null && answer.status in 200..299) {
                update(name, round, RequestStatus.DELIVERED, "", null)
                staticLog(KLogger.Level.INFO, TAG) { "The request of DynDNS client $name was delivered to $host" }
                return
            }
            // Only this exception promises a message without secrets
            val reason = answer?.let { "status ${it.status}" } ?: (result.exceptionOrNull() as? OutgoingException)?.message ?: "request failed"
            val passing = answer == null || answer.status in 500..599 || answer.status in PASSING_STATUSES
            val givesUp = passing.not() || attempt == attempts
            val shown = answer?.let { cleanText(withoutToken(it.text, token), MAX_SHOWN_ANSWER) }
            update(name, round, if (givesUp) RequestStatus.FAILED else RequestStatus.RETRYING, reason, shown)
            staticLog(KLogger.Level.WARN, TAG) { "The request of DynDNS client $name to $host, attempt $attempt failed: $reason" }
            if (givesUp) {
                if (round.once.not() && round.notified.not()) events.emit(failed(name, host, addresses, attempt, reason))
                return
            }
            pause(REQUEST_PAUSES[attempt - 1])
        }
    }

    private fun failed(name: String, host: String, addresses: String, attempts: Int, reason: String) = Event(
        WebhookEvent.DYNDNS_REQUEST_FAILED, "DynDNS request of $name failed",
        "$host did not take $addresses (${if (attempts == 1) "1 attempt" else "$attempts attempts"}): $reason. Kovexy tries again when $name reports or its request is changed.",
        time = clock(), item = name,
    )

    /** Stores how [round] went, unless another one replaced it. */
    @Synchronized
    private fun update(name: String, round: Round, status: RequestStatus, detail: String, answer: String?) {
        if (rounds[name] !== round) throw CancellationException("Replaced by another round")
        if (status != RequestStatus.RETRYING) rounds.remove(name)
        val notified = round.notified || status == RequestStatus.FAILED && round.once.not()
        store.setRequestState(name, RequestState(round.tag, status, clock(), detail, notified))
        if (answer == null) answers.remove(name) else answers[name] = answer
    }
}

/** [text] with `***` for [token] in every form Kovexy sends it, some targets quote what they refuse. */
private fun withoutToken(text: String, token: String): String =
    if (token.isEmpty()) text else setOf(jsonEscape(token), percentEncode(token), token).fold(text) { shown, form -> shown.replace(form, "***") }
