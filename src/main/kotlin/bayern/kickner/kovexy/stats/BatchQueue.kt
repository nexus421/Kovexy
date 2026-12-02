package bayern.kickner.kovexy.stats

import bayern.kickner.klogger.KLogger
import bayern.kickner.klogger.staticLog
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.launch
import kotlinx.coroutines.selects.onTimeout
import kotlinx.coroutines.selects.select
import kotlinx.coroutines.withTimeoutOrNull
import java.util.concurrent.atomic.AtomicLong
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlin.time.TimeSource

private const val TAG = "BatchQueue"

/** Longest wait for the writer to drain the queue on [BatchQueue.close]. */
private val CLOSE_TIMEOUT = 5.seconds

/**
 * A bounded queue in front of a slow writer (SQLite). [offer] never waits: when the queue is full the item is dropped
 * and counted in [dropped]. A background coroutine takes items in batches of at most [batchSize], or what arrived
 * within [flushMillis] after the first item, and hands each batch to [write].
 *
 * Waiting for the next item and the end of the batch time is one atomic choice (`select`), so an item handed to the
 * writer is never lost when the time runs out at the same moment.
 *
 * @param capacity Items that may wait for the writer.
 * @param batchSize Most items written at once.
 * @param flushMillis Longest wait before a partial batch is written.
 * @param name Name in log lines.
 * @param write Writes one batch, a failure counts the batch in [failed].
 */
class BatchQueue<T>(
    capacity: Int,
    private val batchSize: Int,
    private val flushMillis: Long,
    private val name: String,
    private val write: suspend (List<T>) -> Unit,
) {
    private val channel = Channel<T>(capacity)

    @Volatile
    private var writer: Job? = null

    /** Items dropped because the queue was full, since the start. */
    val dropped = AtomicLong()

    /** Items lost because writing their batch failed, since the start. */
    val failed = AtomicLong()

    /** Hands [item] to the writer, returns at once. */
    fun offer(item: T) {
        if (channel.trySend(item).isFailure) dropped.incrementAndGet()
    }

    /** Starts the writer in [scope], it ends after [close] once the queue is empty. */
    fun start(scope: CoroutineScope, dispatcher: CoroutineDispatcher = Dispatchers.IO): Job =
        scope.launch(dispatcher) {
            for (first in channel) writeBatch(collect(first))
        }.also { writer = it }

    @OptIn(ExperimentalCoroutinesApi::class)
    private suspend fun collect(first: T): List<T> {
        val batch = mutableListOf(first)
        val end = TimeSource.Monotonic.markNow() + flushMillis.milliseconds
        while (batch.size < batchSize) {
            val left = -end.elapsedNow()
            if (left <= Duration.ZERO) break
            val next = select<T?> {
                channel.onReceiveCatching { it.getOrNull() }
                onTimeout(left) { null }
            } ?: break
            batch += next
        }
        return batch
    }

    /** Writes everything still queued now, for tests. */
    suspend fun flush() {
        val batch = mutableListOf<T>()
        while (true) batch += channel.tryReceive().getOrNull() ?: break
        if (batch.isNotEmpty()) writeBatch(batch)
    }

    /**
     * Stops taking items and waits until the writer wrote everything queued, including the batch it holds, at most
     * five seconds. Without a running writer the queue is written here.
     */
    suspend fun close() {
        channel.close()
        val job = writer
        if (job == null || job.isCompleted) flush()
        else if (withTimeoutOrNull(CLOSE_TIMEOUT) { job.join() } == null)
            staticLog(KLogger.Level.WARN, TAG) { "$name: the writer did not finish within $CLOSE_TIMEOUT" }
    }

    private suspend fun writeBatch(batch: List<T>) {
        runCatching { write(batch) }.onFailure {
            failed.addAndGet(batch.size.toLong())
            staticLog(KLogger.Level.ERROR, TAG) { "$name: writing ${batch.size} entries failed: ${it.message}" }
        }
    }
}
