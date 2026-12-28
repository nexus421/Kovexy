# Security

What Kovexy protects and how. Known limits are named at the end of a section, points left as they are on purpose in
[Decisions](decisions.md).

## Admin login

- **Three modes:** password only, OIDC only, OIDC and then the password. In password only mode every page, the login
  page and the log at start warn about it.
- **Password:** stored as Argon2id hash (64 MiB, 3 passes) in `kovexy.json`.
- **OIDC** (Dirl's client):
  - Authorization Code Flow with PKCE S256, `state` and `nonce`, a confidential client with `client_secret_basic`.
  - The login attempt lives in a signed cookie, the server keeps no state for it.
  - The ID token comes straight from the token endpoint over TLS. `iss`, `aud`, `azp`, `exp`, `iat` and `nonce` are
    checked. `iat` is required, `azp` must name Kovexy whenever it is there.
  - At most 4 calls to the provider at a time, 2 per address, so one visitor cannot block other logins. A login that
    finds them taken, or whose discovery fails, gets 503 and counts as no failure. A failed token exchange counts, also
    when the provider cannot be reached for it (see [Decisions](decisions.md)).
  - A call ends after 10 seconds, also in the middle of an answer, and reads at most 256 KiB. A provider that hangs
    cannot block later logins.
  - A login whose token exchange ends after a change of the login mode or the provider creates no session.
  - Restrict the client to a group at the provider. `allowedSubjects` is a second barrier, checked again in the
    password step of mode `both`.
- **Mode `both`:** a signed cookie of 5 minutes carries the OIDC identity to the password step.
- **Lockout:** 5 failed logins from one address (IPv6 per /64) lock it out for 15 minutes. Lockouts live in memory,
  a restart ends them.
  - Every attempt counts before the password is checked, so parallel requests get no extra guesses.
  - Only a finished login clears the failures. In mode `both` that is the password step, the OIDC step alone clears
    nothing, and neither does an account that `allowedSubjects` refuses.
  - At most two password checks run at a time. No free check within 5 seconds: 503, not counted.
  - Failed OIDC callbacks count on the same counter. `/auth/callback` is public, a locked address gets 429 there,
    writes nothing and reaches no provider.
  - The lockout keeps at most 100000 addresses in memory. A full table is cleared, so a flood from many addresses
    cannot fill the heap.
  - A cancelled OIDC login, a login cookie older than 10 minutes or two tabs at once count as failures too.
  - A callback without the login cookie is no login and counts nothing, so a foreign page that loads the callback in
    the admin's browser cannot lock the admin out.
  - Every failure is logged and sent as webhook event `adminLoginFailed` (bundled).
- **Sessions:**
  - In SQLite, only the SHA-256 of the token is stored.
  - Cookie `__Host-kovexy-session`: `Secure`, `HttpOnly`, `SameSite=Strict`.
  - 60 idle minutes or 12 hours by default, at most 6 hours idle and 24 hours in total.
- **Fresh login:** changing the login settings, the session lifetime or the password and restoring a backup only work
  within 10 minutes after the login. A taken over session cannot make itself permanent. With OIDC and `forceReauth`
  the provider asks again. The password change shares the lockout of the login.
- **Sessions end:**
  - every other session after a change of the password or the login mode in the admin UI, also through a restore,
  - every session after such a change in `kovexy.json` (also `reset-password` and `login-mode=password`),
  - sessions of subjects removed from `allowedSubjects` at once.
- **Admin UI behind a domain:** a domain has exactly one target, so no app or static page shares the admin UI's origin
  and calls it with the admin's cookie.
  - The admin UI listens on `127.0.0.1` only, it is never reachable from the network directly.
  - Its backend is exactly `127.0.0.1:<admin port>`. Another local spelling of that port (`localhost`, `::1`,
    `127.0.0.2`) is refused, it would reach nothing or another service.
  - The proxy tells the admin UI the real visitor's address with a per-process secret, only for that backend. Behind
    the secret only an IP address is believed.
  - `0.0.0.0` and `::` are refused as backend addresses, they reach the admin UI without being recognized as it.
- **Admin port not available at start:** the proxy runs anyway, the admin UI is tried again every 30 seconds on the
  same port, never on another one.
- **Watchdog probe port:** only on `127.0.0.1`, answers every request with `ok`, serves nothing else.

**Known limits**

- A login that is being checked while the password, the login mode or `allowedSubjects` changes can keep its
  session. This also holds for `reset-password`. After such a change against a leaked password or a removed person,
  end the other sessions once more in Settings a few seconds later.

## Web hardening (taken from Dirl)

- New routes are protected by default. Public are only `/login`, `/auth/start`, `/auth/callback`, `/healthz` and
  `/static/`.
- CSRF: every request other than GET and HEAD needs an `Origin` of the admin UI itself (loopback names included when
  it listens on loopback) or of `publicUrl`, together with `SameSite=Strict`.
- Strict CSP: scripts and styles only from the admin UI, no inline code, no `eval`, no requests by scripts.
- Headers: `nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: same-origin`, `Permissions-Policy`,
  `Cache-Control: no-store`, HSTS when `publicUrl` is HTTPS.
- kotlinx.html escapes all text, no raw HTML, no `innerHTML`. Messages after a redirect come from fixed keys.
- Forms carry the config version, a save based on an old version is refused.
- Forms are read with a size limit of 1 MiB. A bigger body counts as an empty form and is never read into memory.

## The proxy

### TLS and HTTPS

- TLS 1.2 and 1.3 only, AEAD cipher suites only (AES-GCM, ChaCha20).
- HTTPS or nothing: port 80 answers ACME challenges and otherwise only redirects (`308`). No domain and not the fallback
  is ever served over plain HTTP.
- The redirect `Location` is only built from a valid name or IP in `Host`, anything else gets 400. No open redirect.
- The domain is picked by the request's authority. A `Host` header naming another domain gets 400.

### Headers

- `Host` passes unchanged.
- `X-Forwarded-For`, `-Proto` and `-Host` are set by Kovexy. Incoming values are only kept from `trustedProxies`
  (empty by default), so a client cannot fake its address.
- `X-Real-IP` is always the visitor address Kovexy uses itself. Vaultwarden, for example, reads it.
- Removed unless a trusted proxy sent them: `Forwarded`, `True-Client-IP`, `CF-Connecting-IP`, `X-Client-IP`,
  `X-Cluster-Client-IP`, `Client-IP`, `X-Originating-IP`, `X-Remote-IP`, `X-Remote-Addr`, `Fastly-Client-IP`,
  `X-Forwarded`, `Forwarded-For`. Many PHP apps read `Client-IP` first. The same for `X-Forwarded-Prefix`,
  `X-Forwarded-Port`, `X-Forwarded-Server`, `X-Original-URL` and `X-Rewrite-URL`, some apps build links or route by
  them.
- Always removed, the user headers of forward auth tools: `X-Forwarded-User`, `-Email`, `-Preferred-Username`,
  `-Groups`, `Remote-User`, `-Email`, `-Groups`, `-Name`, `X-Remote-User`, `X-WEBAUTH-USER`, `X-Auth-Request-User`,
  `-Email`, `-Groups`, `-Preferred-Username`. Kovexy has no login in front of apps, so an app that trusts them is not
  fooled by a visitor.
- A header rule of a domain cannot touch `X-Kovexy-Client`, the visitor address Kovexy hands to its admin UI. This holds
  for every spelling a rule matches, `X_Kovexy_Client` included.
- `X-Kovexy-Answer` is internal: Kovexy replaces a value the visitor sends and never forwards it.
- The admin cookies (`__Host-kovexy-session`, `-login`, `-pending`) reach only Kovexy's open admin listener. A process
  that holds the admin port while Kovexy does not, or the old port after the admin UI moved, does not get them. One
  exception is decided: a kept connection to the process that held the admin port before Kovexy took it over.
- Removed headers are also caught in spellings with `_`, `.` or another character instead of `-`, which CGI servers
  read as the same header (`X_Real_IP`).
- The query reaches the backend byte for byte. Only what is not valid in a URL (`|`, `{`, `}`, `^`, a backtick, a loose
  `%`), which browsers send raw, is percent-encoded. Letters like `ä` arrive changed when they are sent raw. Browsers
  percent-encode them, a script has to do it too.
- Several `Cookie` headers, one per cookie over HTTP/2, reach the backend joined into one (RFC 9113, 8.2.3).
- Hop-by-hop headers (`Connection` and every header it names, `Keep-Alive`, `Proxy-*`, `Te`, `Trailer`,
  `Transfer-Encoding`, `Upgrade`) are never forwarded.
- The client towards backends keeps no cookies, answers no `401` or `407` itself and decodes nothing, like Jetty's own
  proxy: a cookie a backend sets for one visitor never reaches another, the backend gets no `Accept-Encoding` the
  visitor did not send, and every answer reaches the visitor as the backend sent it, compressed ones included.

### Paths

- A domain has no rules per path, every path goes to its one target unchanged. Only Basic Auth exceptions
  (`pathPrefix`), trap paths and `/.kovexy/` look at the path.
- These rules match the decoded and cleaned path. Encodings, dot segments and path parameters (`/public;x`) cannot
  widen an exception.
- Exceptions of Basic Auth match exactly, also in case. A different spelling then needs the login, the stricter
  side.
- Invalid encoding, NUL or a target that is no path (`OPTIONS *`) gets 400. Jetty refuses ambiguous paths such as
  `//admin` with 400, a raw backslash and empty segments too. Tests pin it, Kovexy's own check lets them pass.
- A `..` segment gets 400 in every spelling (`..`, `%2e%2e`, `..;x`). Kovexy forwards the raw path, and a backend
  that routes before resolving `..` would see another path than the rules. Browsers resolve `..` themselves. Dots
  inside a name and single `.` segments stay allowed.
- An encoded `;`, `/` or `\` (`%3B`, `%2F`, `%5C`) gets 400. Backends read them in different ways (part of the name
  or a separator), so a rule could be skipped whichever way Kovexy read them.
- Paths under `/.kovexy/` are recognized on the cleaned path, `/%2Ekovexy/` never reaches a backend either.

### Slow and broken requests

- A request header must be complete within 60 seconds (see [Configuration](configuration.md#limits)). Without that, a
  trickle of bytes could hold connections open until `maxConnections` is full. A request body has no minimum rate (see
  [Decisions](decisions.md)).
- A broken or cut off body gets 400 `bad request body`, one that stalls for `limits.clientIdleTimeout` 408
  `upload too slow`. The access log only says 499 `client gone` when that answer no longer reaches the visitor.

### Connections and WebSockets

- `limits.maxConnections` closes connections above the total at once.
- `limits.maxConnectionsPerAddress` (256, IPv6 per /56) keeps a single host from taking all connections. Loopback and
  `trustedProxies` are not limited per address.
- `limits.maxAcceptsPerSecond` pauses accepting.
- Kovexy counts open TCP connections itself, Jetty's `ConnectionLimit` miscounts TLS connections with ALPN.
- Response headers of a backend are limited to 64 KiB, those of a WebSocket handshake too. More gets 502 and fails a
  health check.
- WebSocket frames: up to 1 MiB from visitors, 16 MiB from backends, a bigger frame closes the connection.
- At most 128 WebSockets in total and 16 per address (IPv6 per /56), one more gets 503. The place is taken before
  the handshake, so parallel handshakes cannot get past the limit.
- The place is free again once the backend refuses the handshake or `limits.backendResponseTimeout` is over, so a
  backend that never answers cannot use up all places. With `"0s"` it can.
- The relay waits until each frame is written, a side that stops reading slows the other down instead of filling
  the memory. Each frame must be taken within 30 seconds, else the WebSocket ends on both sides.
- A WebSocket that a profile lets in by who the visitor is (an allow list, Basic Auth) needs an `Origin`
  of the same domain, else 403. A browser sends the address and cached credentials along with a WebSocket any page
  opens. Clients without `Origin` are no browsers and pass. A WebSocket to another domain of the same app is refused
  too on such a profile.
- A response a visitor does not read holds about 1.5 MiB and a backend connection. So at most 64 requests per address
  (IPv6 per /56) and 160 in total are forwarded at once, one more gets 503. Loopback has no limit of its own but
  counts for the total.
- HTTP/2: at most 32 streams per connection. A stream whose data the visitor does not take for 30 seconds is cut. A
  quiet stream (a backend thinking, an event stream) is not cut by this, only after `clientIdleTimeout`.

### Backends

- HTTPS backends without `skipCertVerify` need a certificate from a trusted CA that names the configured address: an
  IP as IP entry, a name as DNS entry (`*.` for one label). The common name does not count. Kovexy checks this itself,
  the name checks of the HTTP clients are off or too loose.
- A refused backend certificate is logged as warning with the reason, at most every 10 minutes per server.
- Active health checks only read the status, never the body.
- "Take" on "Add backend":
  - only for ports in the current list of listening ports that no backend uses, only with a session, only on click,
  - one `GET /`, at most 64 KiB, at most 3 seconds to connect and 3 for the answer, no redirects,
  - once TLS is spoken it never falls back to plain text, it never ticks "Any certificate".

### Static files and error pages

- Static files never leave their root, also not through symbolic links.
- A root that holds the data directory (`.` or `/`) serves nothing and logs an error, it would hand out
  `kovexy.json`, the database and the private keys. Use a folder like `www`.
- Hidden files and directories (`.git`, `.env`) are never served or listed, only `.well-known` is.
- Directory listings are off by default. A listing shows only what can be opened, no link out of the root.
- Static files and listings carry `X-Content-Type-Options: nosniff`, so a browser never takes a text file for HTML
  or a script.
- Error pages are neutral and never show internals, also for requests Jetty refuses itself.

### Other

- `TRACE` and `TRACK` always get 405 and never reach a backend, a profile cannot allow them.
- A profile that cannot read the visitor's address refuses the request instead of skipping its checks.
- A ban also cuts running downloads and server-sent events of that address and closes its WebSockets. Static files
  that are being sent finish.

**Known limits**

- A browser sends each WebSocket message as one frame. An app that sends more than 1 MiB per message from the browser
  does not work behind Kovexy.
- A visitor who stops reading holds what the app sends until the relay gives up after about 35 seconds: about 2 MiB
  per WebSocket with small frames, a few frames of up to 16 MiB with big ones. 128 such WebSockets with big frames hold
  more than the heap. Only somebody who can make an app send that much (usually after its login) can fill the memory that way.
  An access profile in front of the app keeps strangers away from it.
- Each WebSocket frame must reach the visitor within 30 seconds. A visitor who reads steadily but slower than about
  4.5 Mbit/s loses the WebSocket at a frame of 16 MiB.
- A config change that withdraws access (an address removed from `allowIps`, a new Basic Auth password, a domain
  disabled) refuses new requests at once. Responses that already run, a download, server-sent events or a camera
  stream, go on until the visitor ends them. WebSockets are closed. To cut everything at once, restart Kovexy
  (`systemctl restart kovexy`).
- A DynDNS report counts only while the client has the password it was made with, a new password drops an address a
  leaked one reported.
- The 160 forwards in total are full with 3 addresses (64 each) or one IPv6 /48. Somebody who asks for big
  responses and does not read them holds them up to `clientIdleTimeout` (HTTP/1.1, 30 seconds on HTTP/2), all other
  visitors get 503 meanwhile. Without the total such visitors filled the heap and ended Kovexy. A few addresses can
  overload a home connection anyway, a lower limit per address would hit households behind one router.
- A request that already waits for its backend when its address is banned still gets its answer. New requests get
  403 at once.
- A DynDNS client that reports a new address removes the old one from the allow lists for new requests. WebSockets
  and responses already open from the old address go on. After a router reconnect they are broken anyway.

## Data on disk

- Every file Kovexy writes is `0600`, directories with keys `0700`, the unit sets `UMask=0077`. `kovexy.json` holds
  the password hash, webhook secrets and the tokens of DynDNS requests. They are readable there and in every backup,
  Kovexy needs them. Whoever takes over the server has them.
- The backup ZIP holds the private keys and is not encrypted. Keep it safe.
- **Restore:**
  - only `kovexy.json`, `kovexy.db` and `.pem` files in certificate directories, with size limits: 4 MiB for
    `kovexy.json`, 256 KiB per `.pem`, 1 GiB in total,
  - config and database are checked completely before anything is replaced. The database must pass SQLite's
    `quick_check`, hold Kovexy's tables and have no trigger or view,
  - upload and database are streamed through files, never held in memory. Temporary files an interrupted restore
    left are deleted at the next start,
  - bans are reloaded at once,
  - a restored database ends every admin login, sessions in the backup may have been ended since,
  - only restore backups you made yourself. A crafted backup can bring back an ended session or end Kovexy, a
    restore needs a fresh admin login anyway.
- A stored key that does not match its certificate is not loaded, the domain gets a new certificate.
- **Command line** (`reset-password`, `login-mode`, `check`, usually as root): never follows a symbolic link inside the
  data directory, creates its files exclusively and changes owner and mode without following links. Whoever controls
  the data directory cannot make it touch another file. Hard links to files of others are refused by the kernel
  (`fs.protected_hardlinks`, on by default in Debian).
- **Logs:**
  - The access log never stores the query string, it often holds tokens.
  - The program log never holds passwords, keys, tokens or cookies.
  - Control characters from requests are escaped, they cannot forge log lines.
  - Webhook URLs show only scheme and host in the audit log and in config errors. Discord, Slack and Telegram carry
    the token in the path.

## Update check

- At most once an hour, only while somebody uses the admin UI, Kovexy asks `api.github.com` for the newest release.
- At most 1 MiB, no redirects, only a tag like `v1.2.3`. Nothing is downloaded.
- Can be turned off under Settings.

## Access profiles

- **Countries:** a visitor of unknown country (no data, private address) is on no country list. A blocked country does
  not block it, an allowed country does not let it in, only `allowIps` and `allowLocal` can. IP rules always apply.
  The status page warns while no data is loaded and a profile allows countries.
- **Country data:** checked against the published SHA-256 sum, stored as `0600`, at most 64 MiB and 1.5 million rows
  per file, so a broken file cannot fill the heap. Only IP addresses and two letter codes count, a host name in the
  file is never looked up. A new download replaces the stored files only after it loaded. The source is trusted: a
  broken file with a matching checksum can end Kovexy at every start until the source publishes a fixed one.
- **Exploit filter:**
  - patterns of Nginx Proxy Manager (MIT) on the raw and the decoded query and on the user agent,
  - the list of ai.robots.txt (MIT) for AI crawlers,
  - nothing from Zoraxy, it is AGPL,
  - patterns are checked in linear time, a crafted 16 KiB query cannot cost minutes of CPU.
- **Trap paths:**
  - ban the address (IPv6 per /64) for all domains,
  - bans are checked before anything else, live in SQLite and survive a restart,
  - at most 10000 bans at once. Above that a trap path only refuses until bans expire. A start loads only active
    bans, the security page shows the newest 200 and the total,
  - they expire on their own or are lifted under Security,
  - a request a browser sends for another site (`Sec-Fetch-Site`, a foreign `Origin` or `Referer`) is only refused,
    never banned. Otherwise any web page could get its visitors banned with an image pointing to `/.env`. Best
    effort: a scanner that sends such headers is refused but not banned.
  - a request from the same site or opened from outside the browser (a link in a mail or messenger, typed in) is
    banned. A browser sends the same headers as a scanner that drives a real browser, the two cannot be told apart.
    So a link to a trap path that someone sends you, or a picture pointing at one on a site with user content, bans
    your address for an hour. Keep trap paths off domains where others post content.
- **Basic Auth** (like Caddy):
  - bcrypt with cost 14 or Argon2id, any password length. An Argon2id hash may ask for at most 64 MiB, so the hash
    checks running at once stay below the heap,
  - unknown users are checked against a fake hash, the answer time tells nothing,
  - a successful check is remembered for 10 minutes under a hash of user, password and stored hash, never the password,
  - 5 failures from one address lock it out of that profile for 15 minutes,
  - a WebSocket from another origin is refused before its credentials are checked, so a foreign page cannot spend
    the 5 attempts with credentials in a `wss://user:password@` URL,
  - at most 4 hash checks at a time, a request waiting longer than 2 seconds gets 503 and does not count,
  - the credentials are removed before the request goes to the backend, also on excepted paths.
- **Rate limits** count per profile and address in one second windows. Old windows are cleared at most once per
  second.
- **Reserved paths:** `/.kovexy/` answers 404 on every domain, never reaches a backend and counts for the rate limit
  of the profile.
- **No captcha:** the Google reCAPTCHA was removed in 0.5.0-test. It added little security, paid solving services
  get past it and behind a login it protects nothing the login does not, so it was not worth its code (KISS). It also
  sent visitor data to Google. Real protection is the login (Basic Auth, OIDC) with allow lists. A public app that
  needs bot protection brings its own or gets a tool like Anubis as its backend.

**Known limits**

- A foreign page can still open `https://user:password@domain/` as a top level navigation, which counts one failed
  Basic Auth attempt per page load. Five such loads lock the visitor's address out of the profile for 15 minutes.
  Refusing it would need a guess from `Sec-Fetch-*` headers, one attempt per page load is too slow to be worth it.

## DynDNS

A domain with `dyndns` answers only `GET /nic/update`, after the access profile of the domain has run. The endpoint
can do one thing: add reported addresses to the allow lists of the profiles of the client that logged in.

- Passwords are generated (24 random bytes), shown once, stored as SHA-256 and compared in constant time.
- A failed login is a security event `BASIC_AUTH_FAILED`, the rate limit of the domain's profile applies.
- A report is written to the state file before it counts. If that fails, the client gets `911` and nothing changes.
- Only public addresses: IPv4 single hosts, IPv6 global hosts or prefixes from /48 to /128. Nothing is resolved by
  name.
- Logs never hold passwords, the `Authorization` header or query values.
- A profile with clients fails closed: without a reported address and without `allowIps` nobody gets in by IP.
- **The request after an address change** ([Usage](usage.md#update-a-dns-record)):
  - The token has a field of its own. After saving it never leaves the server except in the request: not on a page, in
    the log, in the audit log or in a webhook. If the target quotes it, the shown answer has `***` instead, unless the
    target writes it in another encoding than Kovexy sends (`\/` for `/`, as PHP does in JSON).
  - A URL with another scheme, host or port needs the token again. Else a stolen admin session could have it sent to a
    server of its own.
  - No placeholder in the host, a reported address never decides where the token goes. Redirects are not followed.
  - A value is escaped for its place, a reported address or a token cannot add fields to the request.
  - 15 seconds per attempt, at most 4 KiB of the answer are read and 300 characters shown, as text.

**Known limits**

- A profile without clients and with an empty allow list lets everybody in. Removing the last client of such a profile
  opens it, the client page warns.
- A compromised client can put any public address on the allow lists of its profiles. Give a client only the profiles
  meant for its location, and use every login on one device only.

## Audit log and security events

- The audit log records:
  - logins, logouts and failed logins,
  - every config change, from the admin UI with the admin's name, from the file on disk as "File on disk",
  - certificates issued and expired ones removed,
  - backup downloads and restores, password changes, lifted bans.
- Config changes come with a line diff. Secrets show as `***`, a changed secret is only named. Values of request
  header rules count as secrets, they often carry a token.
- Security events record bans, blocked requests by kind, failed Basic Auth and admin logins. Rate limit events at most
  once per address, domain and minute.
- Both live in SQLite and are kept 60 days by default.
