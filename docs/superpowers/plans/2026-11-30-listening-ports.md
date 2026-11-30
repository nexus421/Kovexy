# Listening Ports When Adding a Backend Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `/backends/new` lists the ports that listen on the host and takes one into the form with a single probe.

**Architecture:** A new package `host` reads `/proc/net/tcp` and `/proc/net/tcp6` (pure parser plus a thin reader)
and probes one port with raw sockets. The backend form gets a folded section with one submit button per port. The
buttons post the whole form to `/backends/new/take`, which probes, adds the server and renders the form again
without saving, like a refused form.

**Tech Stack:** Kotlin, Ktor with kotlinx.html, JDK sockets and `SSLSocket`, kotlin.test.

**Spec:** `docs/superpowers/specs/2026-11-30-listening-ports-design.md`

## Global Constraints

- Work on `develop`, no worktrees. Never `git commit`: stage and extend `../COMMIT_MSG.txt`, the user commits.
- Only on `/backends/new`, never on `/backends/{name}`.
- Probe only on click, only for a port that is in the current list. Kovexy never sets `skipCertVerify` itself.
- Hidden: Kovexy's own ports (HTTP and HTTPS listener, admin UI, watchdog probe port) and port 22.
- `0.0.0.0` is taken as `127.0.0.1:<port>`, `::` as `[::1]:<port>`. The same port on both any addresses shows once.
- Probe: timeout 3 seconds per connection, at most 64 KiB read, redirects not followed, title shown as text.
- Every UI text through `t("...")` with a German entry in `src/main/resources/i18n/de.json`. No em dashes, no en
  dashes, no semicolons in prose. KDoc on every public declaration. `.not()` instead of `!`. No inline scripts or
  styles, no `unsafe {}`.
- JUnit skips test methods that do not return `Unit`: write `fun x(): Unit = ...`.

## Review Focus

1. `/proc/net` cannot be read (a unit with `PrivateNetwork`, a non-Linux dev machine): the section says so, the form
   still works. Test in Task 3.
2. A posted port that is no longer listening or was never listed (stale page, forged form): no connection is made,
   the form comes back with a problem. Test in Task 3.
3. Fields typed before "Take" (name, health check path) survive the round trip, and nothing is saved. Test in Task 3.
4. A server that never answers, on either the TLS or the plain attempt, ends within the timeouts and shows as no
   HTTP. Test in Task 2.
5. Titles with entities, line breaks or more than 100 characters show as one clean line. Test in Task 2.

---

### Task 1: Read the listening sockets

**Files:**
- Create: `src/main/kotlin/bayern/kickner/kovexy/host/ListeningPorts.kt`
- Test: `src/test/kotlin/bayern/kickner/kovexy/ListeningPortsTest.kt`

**Interfaces:**
- Produces:
  - `data class ListeningSocket(val address: String, val port: Int, val uid: Int)`: `address` is the bind address as
    text (`0.0.0.0`, `::`, `127.0.0.1`, `::1`, `10.0.0.5`).
  - `fun parseProcNetTcp(text: String): List<ListeningSocket>`: lines in state `0A` only, header skipped, an IPv4 or
    IPv6 table told apart by the length of the address.
  - `fun readListeningSockets(procNet: File = File("/proc/net")): ResultOf2<List<ListeningSocket>, String>`: both
    files, failure text when neither can be read.
  - `fun userNames(passwd: File = File("/etc/passwd")): Map<Int, String>`: empty map when unreadable.
  - `data class PortRow(val target: String, val port: Int, val user: String, val usedBy: String?)`: `target` is the
    `host:port` that "Take" puts into the form, `user` is the name or the UID as text, `usedBy` a backend name.
  - `fun portRows(sockets: List<ListeningSocket>, hidden: Set<Int>, backends: List<BackendConfig>, users: Map<Int, String>): List<PortRow>`:
    sorted by port, then target.

- [ ] **Step 1: Write the failing tests** in `ListeningPortsTest`:

```kotlin
private val tcp = """
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 1 1 0 100 0 0 10 0
   1: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2 1 0 100 0 0 10 0
   2: 0100007F:1F90 0100007F:9C40 01 00000000:00000000 00:00000000 00000000  1000        0 3 1 0 100 0 0 10 0
   3: 0500000A:0BB8 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 4 1 0 100 0 0 10 0
""".trimIndent()
private val tcp6 = """
  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000000000000:0BB8 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 5 1 0 100 0 0 10 0
   1: 00000000000000000000000001000000:20FB 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 6 1 0 100 0 0 10 0
""".trimIndent()

@Test fun parsesIpv4ListenersOnly(): Unit {
    assertEquals(listOf(ListeningSocket("127.0.0.1", 8080, 1000), ListeningSocket("0.0.0.0", 22, 0), ListeningSocket("10.0.0.5", 3000, 0)), parseProcNetTcp(tcp))
}
@Test fun parsesIpv6(): Unit {
    assertEquals(listOf(ListeningSocket("::", 3000, 0), ListeningSocket("::1", 8443, 1000)), parseProcNetTcp(tcp6))
}
@Test fun rowsHideOwnPortsAndSshMergeAnyAddressesAndMarkUsedPorts(): Unit {
    val sockets = parseProcNetTcp(tcp) + parseProcNetTcp(tcp6) + ListeningSocket("0.0.0.0", 443, 0) + ListeningSocket("::", 9000, 0) + ListeningSocket("0.0.0.0", 9000, 0)
    val backends = listOf(BackendConfig("app", listOf(BackendServerConfig("localhost:8080"))))
    val rows = portRows(sockets, hidden = setOf(443), backends = backends, users = mapOf(1000 to "marvin"))
    assertEquals(listOf(
        PortRow("127.0.0.1:8080", 8080, "marvin", "app"),
        PortRow("10.0.0.5:3000", 3000, "0", null),
        PortRow("[::1]:3000", 3000, "0", null),
        PortRow("[::1]:8443", 8443, "marvin", null),
        PortRow("127.0.0.1:9000", 9000, "0", null),
    ), rows)
}
@Test fun unreadableProcIsAFailure(): Unit {
    assertIs<ResultOf2.Failure<String>>(readListeningSockets(File("/nonexistent")))
}
@Test fun userNamesFromPasswd(): Unit {
    val file = Files.createTempFile("passwd", "").toFile().apply { writeText("root:x:0:0::/root:/bin/sh\nmarvin:x:1000:1000::/home/marvin:/bin/fish\n") }
    assertEquals(mapOf(0 to "root", 1000 to "marvin"), userNames(file))
}
```

- [ ] **Step 2: Run them and see them fail**

Run: `./gradlew test --tests 'bayern.kickner.kovexy.ListeningPortsTest'`
Expected: compilation fails, `parseProcNetTcp` is not defined.

- [ ] **Step 3: Implement the interfaces above in `host/ListeningPorts.kt`**

Address decoding: the address field is hex of the kernel's 32-bit words in host byte order (little endian on x86 and
arm64), so reverse the bytes of each 8-character word, then `InetAddress.getByAddress(...).hostAddress`, and print
the any and loopback IPv6 addresses as `::` and `::1` (`Inet6Address.hostAddress` gives `0:0:0:0:0:0:0:1`). Port is
plain big endian hex. `uid` is the 8th whitespace separated column. A row's target: `0.0.0.0` → `127.0.0.1`, `::` →
`[::1]`, other IPv6 in brackets. An IPv4 and an IPv6 any address on the same port give one row (the IPv4 one).
`usedBy`: the first backend with a server whose port matches and whose host is `localhost`, a loopback address, or the
socket's own address.

- [ ] **Step 4: Run them and see them pass**

Run: `./gradlew test --tests 'bayern.kickner.kovexy.ListeningPortsTest'`
Expected: 5 tests pass.

- [ ] **Step 5: Stage**

```bash
git add src/main/kotlin/bayern/kickner/kovexy/host/ListeningPorts.kt src/test/kotlin/bayern/kickner/kovexy/ListeningPortsTest.kt
```

---

### Task 2: Probe one port

**Files:**
- Create: `src/main/kotlin/bayern/kickner/kovexy/host/PortProbe.kt`
- Test: `src/test/kotlin/bayern/kickner/kovexy/PortProbeTest.kt`

**Interfaces:**
- Consumes: `certificateMatchesHost(certificate: X509Certificate, host: String): Boolean` (`proxy/BackendClients.kt`),
  `newEcKeyPair()` and `selfSigned(pair, commonName)` (`tls/CertStore.kt`) in the tests.
- Produces:
  - `sealed interface PortProbe` with `data class Http(val tls: Boolean, val status: Int, val title: String?, val server: String?, val trustedCertificate: Boolean) : PortProbe`
    (`trustedCertificate` is `false` for plain HTTP) and `data object NoHttp : PortProbe`.
  - `suspend fun probePort(host: String, port: Int, timeout: Duration = 3.seconds): PortProbe`, runs on
    `Dispatchers.IO`.
  - `internal fun titleOf(html: String): String?`

- [ ] **Step 1: Write the failing tests** in `PortProbeTest`. Small helper in the test file: a `ServerSocket` on
  `127.0.0.1:0` (optionally an `SSLServerSocket` with a key store from `newEcKeyPair()` plus `selfSigned(pair, "x")`)
  whose accept loop runs a given handler per connection on a daemon thread.

```kotlin
@Test fun plainHttpWithTitle(): Unit = runBlocking {
    // handler: read the request head, write "HTTP/1.1 200 OK\r\nServer: Gitea\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n<html><head><title>Gitea: Git</title></head></html>"
    assertEquals(PortProbe.Http(tls = false, status = 200, title = "Gitea: Git", server = "Gitea", trustedCertificate = false), probePort("127.0.0.1", port))
}
@Test fun selfSignedHttps(): Unit = runBlocking {
    // TLS server with the self signed certificate, answers "HTTP/1.1 302 Found\r\nLocation: /login\r\nConnection: close\r\n\r\n"
    assertEquals(PortProbe.Http(tls = true, status = 302, title = null, server = null, trustedCertificate = false), probePort("127.0.0.1", port))
}
@Test fun sshIsNoHttp(): Unit = runBlocking {
    // handler writes "SSH-2.0-OpenSSH_9.9\r\n" at once, then reads until closed
    assertEquals(PortProbe.NoHttp, probePort("127.0.0.1", port))
}
@Test fun silentServerEndsWithinTheTimeouts(): Unit = runBlocking {
    // handler accepts and never writes
    val took = measureTime { assertEquals(PortProbe.NoHttp, probePort("127.0.0.1", port, timeout = 500.milliseconds)) }
    assertTrue(took < 3.seconds, "took $took")
}
@Test fun closedPortIsNoHttp(): Unit = runBlocking {
    assertEquals(PortProbe.NoHttp, probePort("127.0.0.1", freePort()))
}
@Test fun titleIsOneCleanLine(): Unit {
    assertEquals("A & B <c>", titleOf("<TITLE lang=\"en\">\n  A &amp; B\n &lt;c&gt; </TITLE>"))
    assertEquals(100, titleOf("<title>${"x".repeat(300)}</title>")!!.length)
    assertNull(titleOf("<html>no title</html>"))
    assertNull(titleOf("<title>   </title>"))
}
```

- [ ] **Step 2: Run them and see them fail**

Run: `./gradlew test --tests 'bayern.kickner.kovexy.PortProbeTest'`
Expected: compilation fails, `probePort` is not defined.

- [ ] **Step 3: Implement the interfaces above in `host/PortProbe.kt`**

Order: TLS first (an HTTP server on a TLS port such as nginx answers plain text with an HTTP 400, so plain first
would call it HTTP), with an `SSLContext` whose trust manager accepts everything and records the chain. Handshake
fails or times out: new connection, plain. On either connection send
`GET / HTTP/1.1\r\nHost: <host:port>\r\nUser-Agent: Kovexy\r\nAccept: text/html\r\nConnection: close\r\n\r\n` (no
`Accept-Encoding`), read until close, 64 KiB or the timeout, and parse the status line `HTTP/1.x <code>`. No status
line: try the next step, after plain it is `NoHttp`. Connect and read timeouts are `timeout` each. `trustedCertificate`:
the chain passes the JDK default `X509TrustManager` and `certificateMatchesHost(leaf, host)`. `server`: the `Server`
header, trimmed, at most 100 characters. `title`: `titleOf` on the body as UTF-8. `titleOf` takes the first
`<title ...>...</title>` (case-insensitive), decodes `&amp; &lt; &gt; &quot; &#39;` and numeric entities, collapses
whitespace, trims, cuts to 100 characters, blank is `null`.

- [ ] **Step 4: Run them and see them pass**

Run: `./gradlew test --tests 'bayern.kickner.kovexy.PortProbeTest'`
Expected: 6 tests pass.

- [ ] **Step 5: Stage**

```bash
git add src/main/kotlin/bayern/kickner/kovexy/host/PortProbe.kt src/test/kotlin/bayern/kickner/kovexy/PortProbeTest.kt
```

---

### Task 3: The section in the backend form and "Take"

**Files:**
- Modify: `src/main/kotlin/bayern/kickner/kovexy/proxy/ProxyServer.kt` (new `ownPorts`)
- Modify: `src/main/kotlin/bayern/kickner/kovexy/web/BackendRoutes.kt` (`backendForm`, new route)
- Modify: `src/main/resources/i18n/de.json`, `docs/usage.md` (section "Backends"), `docs/security.md`,
  `docs/development.md` (project layout `host`, endpoint table), `CLAUDE.md` (package list)
- Test: `src/test/kotlin/bayern/kickner/kovexy/AdminWebTest.kt`, `src/test/kotlin/bayern/kickner/kovexy/TranslationsTest.kt`

**Interfaces:**
- Consumes: Task 1 `readListeningSockets`, `userNames`, `portRows`, `PortRow`. Task 2 `probePort`, `PortProbe`.
- Produces:
  - `val ProxyServer.ownPorts: Set<Int>`: HTTP and HTTPS listener ports, `adminPort` and `probePort` when bound (≥ 0).
  - `internal var listeningSource: () -> ResultOf2<List<ListeningSocket>, String> = { readListeningSockets() }` in
    `BackendRoutes.kt`, replaced by tests.
  - Route `POST /backends/new/take` with the whole form plus `take=<target>`. The button:
    `<button type="submit" name="take" value="<target>" formaction="/backends/new/take#servers" formnovalidate>`.
  - `backendForm(...)` gets `ports: ResultOf2<List<PortRow>, String>?` (null on the edit page) and
    `probe: Pair<String, PortProbe>?` (target and result, shown above the server table).

- [ ] **Step 1: Write the failing tests** in `AdminWebTest` (use its `login()` and a `TestBackend` as the listening
  server; set `listeningSource` in the test and restore it in `finally`):

```kotlin
@Test fun newBackendListsListeningPortsAndTakesOne(): Unit = runBlocking {
    // listeningSource = sockets: ListeningSocket("127.0.0.1", testBackend.port, 1000), ListeningSocket("0.0.0.0", 22, 0),
    //                   ListeningSocket("0.0.0.0", harness.ports.https, 0)
    // GET /backends/new: contains "127.0.0.1:<testBackend.port>", contains no "take\" value=\"127.0.0.1:22", no row for ports.https
    // GET /backends/<existing name>: contains no "Listening ports"
    // POST /backends/new/take with version, name=web, healthPath=/hc, serverCount=2, s0.address=, s0.weight=1, take=127.0.0.1:<port>:
    //   status 200, the form shows name "web" and health path "/hc", s0.address value "127.0.0.1:<port>",
    //   s0.tls unchecked, the probe line shows "HTTP 200", kovexy.config.backends unchanged
}
@Test fun takeRefusesAPortThatIsNotListed(): Unit = runBlocking {
    // listeningSource = empty list; POST /backends/new/take with take=127.0.0.1:<testBackend.port>
    //   status 400, problem text "127.0.0.1:<port> is not listening (any more)", s0.address stays empty,
    //   the backend got no request (TestBackend counts none, or use a ServerSocket that fails the test on accept)
}
@Test fun unreadableProcStillShowsTheForm(): Unit = runBlocking {
    // listeningSource = { ResultOf2.Failure("/proc/net/tcp cannot be read") }
    //   GET /backends/new: status 200, the save button is there, the section shows "Listening ports cannot be read"
}
```

  And in `TranslationsTest.everyPageIsTranslated` add a `post("/backends/new/take", form(...take=...))` with a
  listening `TestBackend`, so the section and the probe texts are checked in German.

- [ ] **Step 2: Run them and see them fail**

Run: `./gradlew test --tests 'bayern.kickner.kovexy.AdminWebTest' --tests 'bayern.kickner.kovexy.TranslationsTest'`
Expected: compilation fails, `listeningSource` is not defined.

- [ ] **Step 3: Implement**

  - `ownPorts` in `ProxyServer`.
  - `GET /backends/new`: rows from `listeningSource()` mapped through
    `portRows(it, kovexy.server.ownPorts + 22, kovexy.config.backends, userNames())`.
  - `POST /backends/new/take`: parse the form with the existing `backendFromForm` and show its problems like a
    refused save (nothing is saved), keep `params["version"]`. Recompute the rows. A `take` value that is no row's `target` (or a row with
    `usedBy`) gives the problem `"{0} is not listening (any more)"` with status 400 and no probe. Otherwise
    `probePort(host, port)`, then add `BackendServerConfig(target, tls = probe is Http && probe.tls)` to the servers
    unless that address is already there (then only its `tls` follows the probe). Render with the probe result.
  - In `backendForm`, give the server field set `id = "servers"`. Under the table, when `ports != null`:
    `fold("Listening ports on this host", state = t("{0} found", n))` with a short muted line ("Ports of Kovexy and
    SSH are hidden. Containers show up when Incus forwards their port to the host (proxy device).") and a
    `stack-mobile` table Address, User, and either the take button or "in backend {0}". On failure the fold shows the
    failure text instead of the table. Open the fold when a probe result is shown.
  - Probe line, with the existing status pills: HTTP: `HTTP {0}` plus `title` or `server`. HTTPS trusted: `HTTPS {0}`.
    HTTPS untrusted: `HTTPS {0}` plus the warning "The certificate is self signed or does not name this address. Saving
    fails until you tick Any certificate, only do that for a server on this host." `NoHttp`: "{0} does not answer with
    HTTP or HTTPS."
  - German entries for every new text in `de.json`.
  - Docs: `docs/usage.md` "Backends" (what the list shows, Take, what is hidden, Incus proxy devices yes, `nat=true`
    and container IPs no). `docs/security.md`: the probe only reaches ports in the current list, only from a
    session, only on click, never sets `skipCertVerify`. `docs/development.md`: package `host`, endpoint
    `POST /backends/new/take`. `CLAUDE.md`: `host` in the package list.

- [ ] **Step 4: Run them and see them pass, then the whole build**

Run: `./gradlew build`
Expected: every test passes except `PebbleAcmeTest` (fails on this machine because `/usr/bin/pebble` is not the ACME
test server).

- [ ] **Step 5: Check in the browser**

`./gradlew devRun` (launch config `kovexy-dev`), log in at `http://localhost:18000`, open "Add backend": the demo
backends show as listening ports with "in backend", Take on a free one fills the row and shows the probe. Check at
desktop and phone width.

- [ ] **Step 6: Stage, write the commit message, update the concept files**

```bash
git add -A src docs CLAUDE.md
```

New `../COMMIT_MSG.txt` for this change (the Incus removal is committed first or both go into one message, ask the
user). Add a row to `../kotlin-reverse-proxy/UMSETZUNG.md` §8 (Verlauf) and the decision of 30.11.2026 to
`../kotlin-reverse-proxy/KONZEPT.md` §2.
