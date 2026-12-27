package bayern.kickner.kovexy

import kotlinx.coroutines.runBlocking
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** What Kovexy makes of GitHub's answer about the newest release. */
class UpdateFetchTest {
    private lateinit var github: RawBackend

    @AfterTest
    fun tearDown() = github.close()

    private suspend fun fetch(status: String, body: String): String? {
        github = RawBackend { send("HTTP/1.1 $status\r\nConnection: close\r\nContent-Length: ${body.length}\r\n\r\n$body") }
        return fetchLatestRelease("http://${github.address}/latest").also {
            assertTrue(github.heads.single().any { it.equals("Accept: application/vnd.github+json", ignoreCase = true) }, github.heads.toString())
        }
    }

    @Test
    fun theTagOfTheReleaseCounts(): Unit = runBlocking {
        assertEquals("1.2.3", fetch("200 OK", """{"tag_name":"v1.2.3","body":"notes"}"""))
    }

    /** No release yet, or too many questions of this address. */
    @Test
    fun anotherStatusIsNoRelease(): Unit = runBlocking {
        assertNull(fetch("404 Not Found", """{"tag_name":"v1.2.3"}"""))
    }

    @Test
    fun anAnswerOverTheLimitIsNoRelease(): Unit = runBlocking {
        assertNull(fetch("200 OK", """{"tag_name":"v1.2.3"${" ".repeat(MAX_RELEASE_ANSWER_BYTES)}}"""))
    }

    @Test
    fun anUnreachableGithubIsAnError(): Unit = runBlocking {
        github = RawBackend { }
        val nobody = freePort()
        val error = assertFailsWith<OutgoingException> { fetchLatestRelease("http://127.0.0.1:$nobody/latest") }
        assertEquals("127.0.0.1:$nobody: connection refused", error.message)
    }
}
