package bayern.kickner.kovexy

import kotlin.test.Test
import kotlin.test.assertTrue
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking

/** A webhook bundle keeps at most 100 items, the rest is a count. */
class WebhookBundleTest {
    @Test
    fun webhookBundlesKeepAtMostHundredItems(): Unit = runBlocking {
        val scope = kotlinx.coroutines.CoroutineScope(kotlinx.coroutines.SupervisorJob() + Dispatchers.Default)
        val sent = java.util.Collections.synchronizedList(mutableListOf<String>())
        val hook = bayern.kickner.kovexy.config.WebhookConfig("t", "http://127.0.0.1:9", events = listOf(bayern.kickner.kovexy.config.WebhookEvent.ADMIN_LOGIN_FAILED),
            bundleWindow = kotlin.time.Duration.parse("1s"), template = "{{subject}}")
        val webhooks = bayern.kickner.kovexy.notify.Webhooks(scope, { listOf(hook) }) { _, body -> sent += body; 200 }
        repeat(1001) { webhooks.emit(bayern.kickner.kovexy.notify.Event(bayern.kickner.kovexy.config.WebhookEvent.ADMIN_LOGIN_FAILED, "x$it", "", time = 0, item = "x$it")) }
        kotlinx.coroutines.delay(1500)
        assertTrue("1000 more failed admin logins" in sent, sent.toString())
        scope.coroutineContext[kotlinx.coroutines.Job]?.cancel()
    }
}
