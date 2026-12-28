package bayern.kickner.kovexy

import bayern.kickner.kovexy.config.AccessProfile
import bayern.kickner.kovexy.config.DyndnsClient
import bayern.kickner.kovexy.config.DyndnsRequest
import bayern.kickner.kovexy.config.KovexyConfig
import bayern.kickner.kovexy.config.RequestMethod
import bayern.kickner.kovexy.config.encodeConfig
import bayern.kickner.kovexy.config.parseConfig
import bayern.kickner.kovexy.config.validateConfig
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** The request a DynDNS client can have for the time after its address changed. */
class DyndnsRequestTest {
    /** The example of the docs, sets an A record at Hetzner. */
    private val example = DyndnsRequest(
        url = "https://api.hetzner.cloud/v1/zones/example.com/rrsets/home/A/actions/set_records",
        headers = mapOf("Authorization" to "Bearer {{token}}"),
        body = """{"records":[{"value":"{{ipv4}}"}]}""",
        token = "GEHEIM",
    )

    private fun config(request: DyndnsRequest?) =
        KovexyConfig(accessProfiles = listOf(AccessProfile("p")), dyndnsClients = listOf(DyndnsClient("home", sha256Hex("x"), listOf("p"), request)))

    /** The problems of [request], without the place they all start with. No problem may contain a secret. */
    private fun problems(request: DyndnsRequest): List<String> {
        val found = validateConfig(config(request))
        found.forEach {
            assertFalse("GEHEIM" in it, it)
            assertTrue(it.startsWith("dyndnsClients[0].request"), it)
        }
        return found.map { it.removePrefix("dyndnsClients[0].request").trimStart('.', ' ') }
    }

    private fun assertProblem(expected: String, request: DyndnsRequest) {
        val found = problems(request)
        assertEquals(1, found.size, "$expected: $found")
        assertTrue(expected in found.single(), "Expected: $expected, found: $found")
    }

    @Test
    fun usualRequestsAreFine(): Unit {
        val requests = listOf(
            example,
            DyndnsRequest(RequestMethod.GET, "https://dyn.example.com/nic/update?hostname=home.example.com&myip={{ipv4}}", mapOf("Authorization" to "Basic GEHEIM")),
            DyndnsRequest(RequestMethod.GET, "https://example.com/update/{{token}}/{{ipv6}}", token = "GEHEIM"),
            DyndnsRequest(RequestMethod.PUT, "https://example.com:8443/", mapOf("X-Address" to "{{ipv4}} {{ipv6}}")),
            DyndnsRequest(RequestMethod.PATCH, "http://localhost:8080/hook", body = """{"ttl": 60, "auto": true, "note": null, "weight": -1.5e3, "list": [], "content": "{{ipv4}}"}"""),
            // A token is escaped when it is filled in, whatever it contains
            example.copy(token = """GEHEIM "quoted" \ {{ip}}"""),
        )
        requests.forEach { assertEquals(emptyList(), problems(it), it.url) }
    }

    @Test
    fun onlyHttpsWithAFixedHost(): Unit {
        for (url in listOf("http://example.com/{{ipv4}}", "ftp://example.com/{{ipv4}}", "example.com/{{ipv4}}", "https://example.com/a b/{{ipv4}}", "https:///{{ipv4}}", "")) {
            assertTrue(problems(example.copy(url = url)).any { it.startsWith("url must be an absolute https URL") }, "$url: ${problems(example.copy(url = url))}")
        }
        // A typo, the braces would go out with the token next to them
        for (url in listOf("https://example.com/{{ipv4}}}}", "https://example.com/{{ipv4}}?k={{token}}}}", "https://example.com/}}{{ipv4}}")) assertProblem("url must be an absolute https URL", example.copy(url = url))
        // Whoever fakes a report must not choose where the token goes
        assertProblem("url must not have a placeholder in the host", example.copy(url = "https://{{ipv4}}.example.com/"))
        assertProblem("url must not have a placeholder in the host", example.copy(url = "https://example.com:{{ipv4}}?a"))
        // Neither reaches the server, the request would fail without a hint
        assertProblem("url must not contain a user name or password", example.copy(url = "https://user:GEHEIM@example.com/"))
        assertProblem("url must not contain a #", example.copy(url = "https://example.com/#GEHEIM"))
    }

    @Test
    fun onlyKnownPlaceholders(): Unit {
        val text = "unknown placeholder, only {{ipv4}}, {{ipv6}} and {{token}} exist"
        assertProblem("url has an $text", example.copy(url = "https://example.com/{{ip}}"))
        assertProblem("header Authorization has an $text", example.copy(headers = mapOf("Authorization" to "Bearer {{GEHEIM}}")))
        for (typo in listOf("{{ip}}", "{{ ipv4 }}", "{{IPv4}}", "{{ipv4}", "{{}}")) {
            assertProblem("body has an $text", example.copy(body = """{"new":"{{ipv4}}","value":"$typo"}"""))
        }
    }

    @Test
    fun anAddressMustBeUsed(): Unit {
        assertProblem("needs {{ipv4}} or {{ipv6}} in the url, a header or the body", example.copy(body = """{"token":"{{token}}"}"""))
        assertProblem("needs {{ipv4}} or {{ipv6}} in the url, a header or the body", example.copy(body = ""))
    }

    @Test
    fun aUsedTokenMustBeThere(): Unit {
        assertProblem("token must not be empty, the request uses {{token}}", example.copy(token = ""))
        assertProblem("token must not be empty, the request uses {{token}}", DyndnsRequest(url = "https://example.com/{{token}}/{{ipv4}}"))
        assertProblem("token must not be empty, the request uses {{token}}", DyndnsRequest(url = "https://example.com/{{ipv4}}", body = """["{{token}}"]"""))
    }

    /** Copied with its line break, a token would split the request. */
    @Test
    fun noLineBreaksInHeadersAndToken(): Unit {
        assertProblem("token must not contain line breaks or control characters", example.copy(token = "GEHEIM\n"))
        assertProblem("token must not contain line breaks or control characters", example.copy(token = "GEHEIM\u0000"))
        assertProblem("header X-A must not contain line breaks or control characters", example.copy(headers = example.headers + ("X-A" to "GEHEIM\r\nX-B: 1")))
    }

    @Test
    fun headersTheClientSetsAreRefused(): Unit {
        for (name in listOf("Host", "content-length", "Connection", "Expect", "Upgrade")) {
            assertProblem("header $name cannot be set", example.copy(headers = example.headers + (name to "GEHEIM")))
        }
        assertProblem("has a header without a valid name", example.copy(headers = example.headers + ("GEHEIM GEHEIM" to "1")))
        assertProblem("has a header without a valid name", example.copy(headers = example.headers + ("" to "1")))
    }

    @Test
    fun getHasNoBody(): Unit =
        assertProblem("body must be empty with GET", DyndnsRequest(RequestMethod.GET, "https://example.com/{{ipv4}}", body = """{"a":"GEHEIM"}"""))

    @Test
    fun brokenJsonIsFoundBeforeTheProviderFindsIt(): Unit {
        val broken = listOf(
            """{"value":"{{ipv4}}"""",
            """{"value":"{{ipv4}}",}""",
            """{"value":"{{ipv4}}"} GEHEIM""",
            """{value:"{{ipv4}}"}""",
            """{'value':'{{ipv4}}'}""",
            """value={{ipv4}}""",
        )
        broken.forEach { assertProblem("body is no valid JSON", example.copy(body = it)) }
        // The likeliest mistake, and one a parser may let pass
        assertProblem("body is no valid JSON, text and placeholders need quotes", example.copy(body = """{"records":[{"value":{{ipv4}}}]}"""))
        assertProblem("body is no valid JSON, text and placeholders need quotes", example.copy(body = """{"value":"{{ipv4}}","other":GEHEIM}"""))
        assertProblem("body is no valid JSON, see line 3", example.copy(body = "{\n  \"a\": \"{{ipv4}}\",\n  \"b\" \"GEHEIM\"\n}"))
        for (type in listOf("application/json", "application/vnd.api+json; charset=utf-8")) {
            assertProblem("body is no valid JSON", example.copy(headers = example.headers + ("content-type" to type), body = "value={{ipv4}}"))
        }
        assertEquals(emptyList(), problems(example.copy(headers = example.headers + ("content-type" to "application/x-www-form-urlencoded"), body = "value={{ipv4}}&key={{token}}")))
    }

    /** One round of fixing is enough. */
    @Test
    fun allProblemsAtOnce(): Unit {
        val found = problems(DyndnsRequest(RequestMethod.GET, "http://example.com/{{token}}", mapOf("Host" to "a", "X-A" to "{{x}}"), body = "{"))
        assertEquals(6, found.size, found.joinToString("\n"))
    }

    @Test
    fun aConfigWithoutARequestStaysAsItIs(): Unit {
        val text = encodeConfig(config(null))
        assertFalse("request" in text, text)
        assertEquals(config(null), (parseConfig(text) as ResultOf2.Success).value)
    }

    @Test
    fun aRequestIsWrittenAndRead(): Unit {
        val text = encodeConfig(config(example.copy(method = RequestMethod.PUT)))
        assertTrue("\"method\": \"PUT\"" in text, text)
        assertEquals(config(example.copy(method = RequestMethod.PUT)), (parseConfig(text) as ResultOf2.Success).value)
        assertFalse("method" in encodeConfig(config(example)), "POST is the default")
    }

    /** Written by hand, the message goes to the log and to every webhook for a broken config. */
    @Test
    fun aParseErrorDoesNotShowTheToken(): Unit {
        val text = encodeConfig(config(example))
        for (broken in listOf(text.replace("\"GEHEIM\"", "\"GEHEIM\" x"), text.replace("\"token\"", "\"method\": \"DELETE\", \"token\""), text.replace("\"token\"", "\"tokn\""))) {
            val problems = (parseConfig(broken) as ResultOf2.Failure).value
            assertFalse(problems.any { "GEHEIM" in it }, problems.toString())
        }
    }
}
