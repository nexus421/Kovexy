# Decisions

Points that reviews and audits found and that are left as they are on purpose, each with its reason. Together with the
"Known limits" in [Security](security.md) and [Configuration](configuration.md) they are decided: do not report them
again unless the reason no longer holds. Rule for fixes: only what an outside visitor can trigger. A hostile own
backend, a misused admin login, a crafted backup or a local process are named, not fixed.

## Proxy

- **Redirect to HTTPS for any valid `Host`:** no open redirect, the requester only redirects itself.
- **TLS:** only CBC suites are excluded. The curve order stays the JVM default, it changes nothing for real clients.
- **HTTP/2:** Jetty answers some malformed requests with 400 instead of a stream error (h2spec). Harmless.
- **`%2F`, `%3B`, `%5C`, `%25` always 400:** breaks apps that need them in the path (GitLab API, npm scopes in
  Verdaccio) and files with a `%` in their name, also with a static target. Safer than any way of reading them: with
  `%25`, `/public/%252e%252e/admin` would get past a Basic Auth exception to a backend that decodes twice.
- **Path segments ending in a dot or space** (`/admin./x`) are not cleaned. Only Windows backends read them as
  `/admin/x`, Kovexy targets Linux backends.
- **`X-Forwarded-For` entries with a port** (`ip:port`) from a trusted proxy are skipped. Common proxies send only the
  address.
- **Limits count IPv6 per /56:** a holder of a /48 can still fill the global connection limit.
- **WebSocket `Origin`** is compared by host only, not scheme and port. Domains are HTTPS on 443 only.
- **Exploit filter runs before the rate limit:** a few milliseconds of CPU per request above the limit, no real gain.
- **One target per domain, no rules per path:** one app per name is the home server case. A path of an app that needs
  other protection gets a domain of its own, single open paths a Basic Auth exception.
- **Trap paths and `/.kovexy/` are case sensitive:** traps only detect, they protect nothing.
- **The fallback may lead to the admin UI:** unknown hosts share no origin with another service.
- **Static files:** no `Range` requests, always the whole file with 200.
- **No retry** when a backend closes a kept connection without saying so (502). Common servers announce it.
- **A backend host that no backend uses any more is cut off at once,** running responses included. Only changing the
  address or removing the backend does this.
- **A backend whose address changes during a health check** can be reported as down once, with its old address. Only
  a message, the new address is not affected.
- **`Expect: 100-continue` goes on to the backend:** one that never answers `100` (an HTTP/1.0 server) leaves the
  request hanging until the client gives up. Browsers do not send it, and dropping it would keep a backend from refusing
  an upload before its body.
- **One client per job:** Jetty's client for everything towards backends (HTTP, WebSockets, health checks), because it
  passes frames and headers on untouched and has limits for both. Ktor over the JDK's client for Kovexy's own requests
  (webhooks, OIDC, update check, country data), because TLS comes with the updates of the JDK and one time limit covers
  the whole request. Ktor's CIO client only speaks TLS 1.2, checks names even when told not to and has no limit for
  headers.
- **WebSocket handshakes are checked as strictly as the standard asks:** a backend with a wrong `Sec-WebSocket-Accept`,
  or a subprotocol or extension nobody asked for, gets 502. Browsers refuse such an answer too.
- **A visitor who leaves during a WebSocket handshake** is not noticed. The place is taken until the backend answers or
  `limits.backendResponseTimeout` is over.
- **128 WebSockets in total,** although 128 visitors who read nothing can hold more than the heap for about 35 seconds.
  A lower total would cut real use, and only somebody an app lets receive a lot can do it.
- **Static files do not count for the forward limits.** A visitor who does not read holds up to about 3 MiB per
  download, so it takes files from about 1 MiB and a few hundred such connections to fill the heap. Kovexy then
  restarts by itself, nobody gets in, and the JVM keeps the rest of the host stable.
- **No minimum rate for uploads:** uploads that trickle from three addresses can take all 160 places for forwards, then
  everybody else gets 503. A limit would not keep them out: 512 bytes per second on 160 connections are 80 KB per
  second, and it can cut real uploads over a bad connection. Nobody gets in that way, and a domain with an access
  profile gives no place to a visitor the profile refuses.

## Admin UI and login

- **The status page does not update itself:** it shows the state of the moment it was opened, the header says when. Live
  updates would run every query again for every open tab.
- **Backup download without a fresh login,** although it holds the password hash: the fresh login only guards changes
  that make a session permanent, a session reaches the same data anyway.
- **Backends and access profiles with `/`, `\` or `%` in their name, or named `new`,** cannot be opened in the admin UI
  afterwards, only in `kovexy.json`. Refusing such names would refuse configs that have them.
- **The OIDC step of mode `both` survives a change of the provider** for its 5 minutes.
- **Failed OIDC callbacks with a login cookie count for the lockout,** provider mishaps included. Callbacks without the
  cookie count nothing.
- **A refused login start after a failed OIDC discovery starts the 15 second pause again.** Only possible before the
  first successful discovery after a start or a change of the OIDC settings (`oidc`, `publicUrl`, `loginMode`), it
  ends after 15 seconds without login attempts.
- **A local process that held the admin port when Kovexy started** can keep a connection from that time, and Kovexy
  sends the admin cookies and the relay secret over it after it took the port over. A local process is named, not
  fixed.

## Data

- **Restore is not atomic:** a failure half way can leave a mix, a restore point is written before. A crafted backup
  can get past the trigger check, only restore your own backups.
- **ACME:** the chain is installed without matching it against the key, and the key is written before the chain. A
  pair that does not match is refused at the next start and issued again.
- **No `VACUUM`:** the database never shrinks, SQLite reuses free pages.
- **DynDNS reports never expire:** routers report only on a change, an expiry would lock them out.
- **Webhooks over plain HTTP** are allowed, the admin's choice.
- **The shown answer of a DynDNS target can hold the token** if the target quotes it in another encoding than Kovexy
  sends (`\/` for `/`, as PHP does in JSON). Only a logged in admin sees it, and a backup holds the token anyway.
- **One request per DynDNS client:** further names follow with a CNAME record. A list would need retries, a state and a
  form for each entry.
- **The answer to a DynDNS request is not read for its meaning:** 200 to 299 is a success, even if the text says
  something else (common with dyndns2 services). Kovexy knows no provider.
- **The body of a DynDNS request is readable in the audit log,** like the template of a webhook. A secret belongs into the
  token field.

## Build and release

- **Release checksum in the same release as the JAR,** no signature or build provenance. Look at it again before 1.0.
- **Second Maven repository without `exclusiveContent`:** every artifact is pinned by SHA-256 in
  `gradle/verification-metadata.xml`.
- **The JAR runs on Linux only:** SQLite's libraries for other systems are left out.
- **No Semgrep or ZAP in CI.**

## Scanner reports that are no problem

- ZAP "Absence of Anti-CSRF Tokens": `Origin` check plus `SameSite=Strict`, tested.
- ZAP "HTTP Only Site": the admin UI is on loopback, from outside only through HTTPS.
- ZAP "Bypassing 403": compared a POST without `Origin` (CSRF refusal) with a GET.
- ZAP "Cross-Origin-Embedder-Policy missing": only needed with `SharedArrayBuffer`.
- ZAP "Private IP Disclosure": showing addresses is the access log's job.
- Semgrep bcrypt hash in `kovexy.example.json`: an example value.
