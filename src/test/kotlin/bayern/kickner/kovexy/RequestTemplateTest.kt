package bayern.kickner.kovexy

import bayern.kickner.kovexy.config.DyndnsRequest
import bayern.kickner.kovexy.config.RequestMethod
import bayern.kickner.kovexy.dyndns.ClientReport
import bayern.kickner.kovexy.dyndns.DyndnsStore
import bayern.kickner.kovexy.dyndns.FilledRequest
import bayern.kickner.kovexy.dyndns.RequestState
import bayern.kickner.kovexy.dyndns.RequestStatus
import bayern.kickner.kovexy.dyndns.fillRequest
import bayern.kickner.kovexy.dyndns.parseReported
import bayern.kickner.kovexy.dyndns.previewRequest
import bayern.kickner.kovexy.dyndns.requestTag
import java.io.File
import java.nio.file.Files
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** How the request of a DynDNS client is filled, and how its state is kept. */
class RequestTemplateTest {
    private val dir: File = Files.createTempDirectory("kovexy-request").toFile()

    @AfterTest
    fun tearDown() {
        dir.setWritable(true)
        dir.deleteRecursively()
    }

    private val both = ClientReport("1.2.3.4/32", "2003:d5:df4a:a500::/56", 0, "x")
    private val all = "{{ipv4}} {{ipv6}} {{token}}"

    private fun fill(request: DyndnsRequest, report: ClientReport = both): FilledRequest = (fillRequest(request, report) as ResultOf2.Success).value

    @Test
    fun placeholders(): Unit {
        val filled = fill(DyndnsRequest(RequestMethod.PUT, "https://example.com/{{token}}?a={{ipv4}}&b={{ipv6}}&c={{ipv4}}", mapOf("X-A" to all, "X-B" to "fixed"), """{"a":"$all"}""", """t"k/n +&\"""))
        assertEquals(RequestMethod.PUT, filled.method)
        assertEquals("https://example.com/t%22k%2Fn%20%2B%26%5C?a=1.2.3.4&b=2003%3Ad5%3Adf4a%3Aa500%3A%3A%2F56&c=1.2.3.4", filled.url)
        assertEquals(mapOf("X-A" to """1.2.3.4 2003:d5:df4a:a500::/56 t"k/n +&\""", "X-B" to "fixed"), filled.headers)
        assertEquals("""{"a":"1.2.3.4 2003:d5:df4a:a500::/56 t\"k/n +&\\"}""", filled.body)
    }

    /** What a value needs in the body depends on the kind of the body. */
    @Test
    fun theBodyIsEscapedForItsType(): Unit {
        fun body(type: String?, token: String) =
            fill(DyndnsRequest(url = "https://example.com/", headers = if (type == null) emptyMap() else mapOf("content-type" to type), body = "ip={{ipv4}}&key={{token}}", token = token)).body
        assertEquals("ip=1.2.3.4&key=a%26b%22c%20d", body("application/x-www-form-urlencoded; charset=utf-8", "a&b\"c d"))
        assertEquals("ip=1.2.3.4&key=a&b\\\"c d", body(null, "a&b\"c d"))
        assertEquals("ip=1.2.3.4&key=a&b\"c d", body("text/plain", "a&b\"c d"))
    }

    /** Filled in one go, else a token could bring placeholders of its own. */
    @Test
    fun aTokenIsNotFilledItself(): Unit {
        val filled = fill(DyndnsRequest(url = "https://example.com/{{ipv4}}", headers = mapOf("X-A" to "{{token}} {{ipv4}}"), token = "{{ipv4}}\$1{{token}}"))
        assertEquals("{{ipv4}}\$1{{token}} 1.2.3.4", filled.headers["X-A"])
    }

    @Test
    fun aSingleIpv6HostHasNoPrefix(): Unit =
        assertEquals("2003:d5::1", fill(DyndnsRequest(url = "https://example.com/", headers = mapOf("X-A" to "{{ipv6}}")), both.copy(ipv6 = "2003:d5::1/128")).headers["X-A"])

    @Test
    fun missingAddress(): Unit {
        val v4 = DyndnsRequest(url = "https://example.com/{{ipv4}}")
        val v6 = DyndnsRequest(url = "https://example.com/", headers = mapOf("X-A" to "{{ipv6}}"))
        assertEquals("no IPv4 address reported", (fillRequest(v4, both.copy(ipv4 = null)) as ResultOf2.Failure).value)
        assertEquals("no IPv6 address reported", (fillRequest(v6, both.copy(ipv6 = null)) as ResultOf2.Failure).value)
        assertTrue(fillRequest(v4, both.copy(ipv6 = null)) is ResultOf2.Success, "only what the request uses must be there")
    }

    @Test
    fun tagFollowsAddressAndRequest(): Unit {
        val request = DyndnsRequest(url = "https://example.com/{{ipv4}}", headers = mapOf("X-A" to "{{token}}"), body = "{}", token = "t")
        val tag = requestTag(fill(request))
        assertTrue(tag.matches("[0-9a-f]{16}".toRegex()), tag)
        assertEquals(tag, requestTag(fill(request.copy())))
        assertEquals(tag, requestTag(fill(request, both.copy(ipv6 = null, updated = 5))), "an address the request does not use")
        val others = listOf(
            fill(request, both.copy(ipv4 = "1.2.3.5/32")), fill(request.copy(token = "u")), fill(request.copy(headers = request.headers + ("X-B" to "1"))),
            fill(request.copy(method = RequestMethod.PUT)), fill(request.copy(body = "[]")), fill(request.copy(url = "https://example.com/{{ipv4}}/")),
        )
        assertEquals(others.size + 1, (others.map(::requestTag) + tag).toSet().size)
        // The parts must not run into each other
        val (left, right) = listOf("/" to "", "" to "/").map { (end, body) -> requestTag(fill(DyndnsRequest(url = "https://example.com/{{ipv4}}$end", body = body))) }
        assertNotEquals(left, right)
    }

    @Test
    fun previewHidesTheToken(): Unit {
        val request = DyndnsRequest(url = "https://example.com/{{token}}/{{ipv4}}", headers = mapOf("X-A" to "Bearer {{token}}"), body = """["{{token}}","{{ipv6}}"]""", token = "GEHEIM")
        val shown = previewRequest(request, both)
        assertEquals("https://example.com/***/1.2.3.4", shown.url)
        assertEquals("Bearer ***", shown.headers["X-A"])
        assertEquals("""["***","2003:d5:df4a:a500::/56"]""", shown.body)

        val example = previewRequest(request, null)
        assertFalse("{{" in example.url + example.body, "${example.url} ${example.body}")
        assertNotEquals(shown.url, example.url)
        assertEquals("""["***","{{ipv6}}"]""", previewRequest(request, both.copy(ipv6 = null)).body, "an address the client did not report")
    }

    private val state = RequestState("0123456789abcdef", RequestStatus.RETRYING, 5, "status 503")

    private fun DyndnsStore.report(client: String, address: String) = report(client, "hash", listOf((parseReported(address) as ResultOf2.Success).value))

    @Test
    fun stateIsKept(): Unit {
        val file = File(dir, "state.json")
        val store = DyndnsStore(file)
        assertNull(store.requestState("home"))
        store.report("home", "1.2.3.4")
        store.setRequestState("home", state)
        store.report("home", "1.2.3.5")
        assertEquals(state, store.requestState("home"), "a report keeps it")
        val reopened = DyndnsStore(file)
        assertEquals(state to "1.2.3.5/32", reopened.requestState("home") to reopened.lastReport("home")?.ipv4)

        store.setRequestState("other", state)
        store.setRequestState("home", null)
        assertEquals(null to state, DyndnsStore(file).run { requestState("home") to requestState("other") })
        store.retain(setOf("home"))
        assertEquals(null to "1.2.3.5/32", DyndnsStore(file).run { requestState("other") to lastReport("home")?.ipv4 })
    }

    @Test
    fun aStateFileOfAnOlderVersionIsRead(): Unit {
        val file = File(dir, "state.json").apply { writeText("""{ "clients": { "home": { "ipv4": "1.2.3.4/32", "updated": 1, "credential": "x" } } }""") }
        val store = DyndnsStore(file)
        assertEquals("1.2.3.4/32", store.lastReport("home")?.ipv4)
        assertNull(store.requestState("home"))
    }

    /** A full disk must not make Kovexy send the same request again and again. */
    @Test
    fun aStateThatCannotBeWrittenStaysInMemory(): Unit {
        val store = DyndnsStore(File(dir, "gone/state.json"))
        dir.setWritable(false)
        store.setRequestState("home", state)
        assertEquals(state, store.requestState("home"))
    }
}
