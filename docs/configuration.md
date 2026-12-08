# Configuration

## Command line

Arguments are `key=value` pairs or single words.

| Argument | Effect |
|---|---|
| `dataDir=<path>` | Data directory, default `/var/lib/kovexy` |
| `check` | Validates `kovexy.json` and exits |
| `reset-password` | New random admin password, printed once. A running Kovexy uses it at once and ends every session |
| `login-mode=password` | Back to password only, for example when the OIDC provider is down |

| Exit code | Meaning |
|---|---|
| `0` | Success |
| `1` | Unexpected failure |
| `64` | Unknown argument |
| `78` | Config rejected or a proxy port cannot be bound. systemd restarts it with a growing delay |
| `143` | Normal end after `systemctl stop` |

`reset-password` and `login-mode=` usually run as root. The file keeps the owner of the old one, so the service can
still write it.

## The config file

Everything lives in `<dataDir>/kovexy.json`. The admin UI writes it, edits by hand are picked up while running.

- Every change is checked completely and applied at once.
- Unknown fields are errors, a typo never falls back to a default.
- All problems are reported at once.
- A file is taken whole or not at all. An invalid file changes nothing: the error goes to the log and the webhook
  event `configInvalid`, every admin page shows a warning.
- Missing fields take their default. Kovexy writes only values that differ from it.
- Before every save the old file goes to `<dataDir>/backups/` (the last 10 stay). The new file is written atomically.
- Durations are text: `"30s"`, `"5m"`, `"12h"`, `"90d"`.

[kovexy.example.json](../kovexy.example.json) shows every field.

- Its password hashes (Basic Auth users) are examples. Replace them with your own before you use a profile.

### Top level

| Field | Default | Meaning |
|---|---|---|
| `admin` | see below | Admin UI |
| `acme` | see below | Certificates |
| `listeners` | 80 plain, 443 TLS | Fixed in this version, another value is an error |
| `trustedProxies` | `[]` | IPs or CIDR ranges whose `X-Forwarded-*` headers are believed |
| `fallback` | static files from `<dataDir>/www` | Answer for names that no domain serves |
| `accessProfiles` | `[]` | Access profiles, see below |
| `dyndnsClients` | `[]` | DynDNS clients, see below |
| `aiCrawlers` | no changes | Changes to the shipped AI crawler list, see below |
| `backends` | `[]` | Backends, one server each |
| `domains` | `[]` | Domains with their name and routes |
| `webhooks` | `[]` | Webhook targets |
| `limits` | see below | Timeouts and sizes |
| `retention` | see below | How long data is kept |
| `updateCheck` | `true` | Asks GitHub for a newer release while somebody uses the admin UI |
| `language` | `"en"` | Admin UI in `"en"` or `"de"`. Logs, config errors, webhooks, docs and visitor pages stay English |
| `webSocketCloseDelay` | `"0s"` | Time open WebSockets get after a config change before they close |

### `admin`

| Field | Default | Meaning |
|---|---|---|
| `host` | `"127.0.0.1"` | Address of the admin UI |
| `port` | `8000` | Port, not 80 or 443 |
| `publicUrl` | empty | Address in the browser when reached through a domain, for example `https://proxy.example.com`. The only `Origin` accepted besides the local address |
| `loginMode` | `"password"` | `"password"`, `"oidc"` or `"both"` (OIDC, then the password). OIDC needs `oidc` and `publicUrl`, `both` also a password |
| `passwordHash` | empty | Argon2id hash (at most 64 MiB). Empty on the first start, Kovexy then creates a password and prints it once |
| `oidc` | empty | See below |
| `session.idleTimeout` | `"60m"` | `1m` to `6h` |
| `session.maxAge` | `"12h"` | `idleTimeout` to `24h` |

- Host and port can change while running, the admin UI moves at once.
- If the address cannot be bound at start, the proxy runs anyway and the admin UI is tried again every 30 seconds.
  A later change that cannot be bound keeps the old address.
- With `0.0.0.0` or `::` the local address counts as loopback.
- `oidc`: `issuer`, `clientId`, `clientSecret`, `allowedSubjects` (empty: everybody the provider lets through),
  `forceReauth` (default `true`), `scopes` (default `["openid", "profile"]`). Callback URL:
  `<publicUrl>/auth/callback`.

### `acme`

| Field | Default | Meaning |
|---|---|---|
| `directory` | Let's Encrypt production | ACME directory URL |
| `staging` | `false` | Let's Encrypt staging instead of `directory` |
| `email` | empty | Optional contact address |

- The admin UI offers Let's Encrypt and its staging. Another CA only through `directory` in the file. It must work
  without external account binding (EAB) and with HTTP-01. The admin UI then shows and keeps it.
- Using ACME means agreeing to the terms of service of the CA.

### `backends[]`

| Field | Default | Meaning |
|---|---|---|
| `name` | required | Unique, targets refer to it |
| `address` | required | `host:port`, IPv6 as `[address]:port`. Not `0.0.0.0` or `::` |
| `tls` | `false` | HTTPS to the backend |
| `skipCertVerify` | `false` | Accepts any certificate, for example self-signed |
| `healthCheck.path` | empty | Without a path only passive checks |
| `healthCheck.interval` | `"30s"` | |
| `healthCheck.timeout` | `"5s"` | |
| `healthCheck.expectStatus` | `200` | |

- With `tls` the `Host` header carries the backend address, like Caddy. `X-Forwarded-Host` keeps the original name.
- Without `skipCertVerify` the certificate must come from a trusted CA and name the address: an IP as IP entry, a name
  as DNS entry. A backend set up by IP with a certificate for its name needs the name as address.

### `domains[]` and `routes[]`

| Field | Default | Meaning |
|---|---|---|
| `name` | required | Exact lower case name, no wildcards. One name per domain, several names on the same backend are several domains |
| `access` | empty | Access profile for the whole domain |
| `enabled` | `true` | |
| `accessLog` | `true` | Requests go to the access log. Statistics count them anyway |
| `dyndns` | `false` | Answers only `GET /nic/update` (dyndns2), everything else 404. No routes allowed |
| `routes[].path` | required | Starts with `/`. A prefix path has no trailing slash |
| `routes[].match` | `"prefix"` | `"prefix"` or `"exact"`. Exact matches that path only, `/status/` is another path. Use a prefix to cover both |
| `routes[].stripPrefix` | `false` | Only for backend targets, see below |
| `routes[].target` | required | See below |
| `routes[].requestHeaders` | `[]` | `{ "action": "set" \| "add" \| "remove", "name": "...", "value": "..." }` |
| `routes[].responseHeaders` | `[]` | Same format |
| `routes[].access` | empty | Access profile that replaces the one of the domain completely |
| `routes[].enabled` | `true` | |

- Domains are reachable over HTTPS only. Port 80 answers everything except ACME challenges with `308` to HTTPS.
- `stripPrefix`: the backend gets the raw path below the prefix. A path with `.` segments is normalized first. A
  path with `..` gets 400 on every route (docs/security.md "Paths").

`target` is one of:

| `type` | Fields |
|---|---|
| `"backend"` | `backend` |
| `"static"` | `root` (absolute or relative to the data directory), `directoryListing` (default `false`). Hidden files are never served, except `.well-known` |
| `"redirect"` | `url`, `status` (`307` default or `301`), `keepPath` (default `true`) |
| `"deny"` | `status` (default `404`), `html` (optional own page) |

### `dyndnsClients[]`

| Field | Meaning |
|---|---|
| `name` | User name in the router. Letters, digits, `.`, `_`, `-`, at most 64 characters, `new` is reserved. Unique |
| `passwordHash` | SHA-256 of the generated password. The admin UI creates the password and shows it once |
| `profiles` | Access profiles, at least one |

- Reported addresses are **not** in `kovexy.json` but in `<dataDir>/dyndns-state.json`. A router update never changes
  the config version, the backups or the audit log.
- The allow list of a profile is its `allowIps` plus the addresses of all its clients. A client only ever changes its
  own addresses.
- Stored reports count right from the start. The report of a removed client is deleted. A report counts only while
  the client's `passwordHash` is the one it was made with.
- A profile whose clients have no address at all lets nobody in by IP (fails closed).

### `fallback`

`{ "type": "static" | "backend" | "redirect" | "notFound" | "noResponse", ... }` with the fields of the targets.

- `static` with an empty `root` serves `<dataDir>/www`, Kovexy puts a neutral page there on the first start.
- `noResponse` answers with an empty `204` and closes the connection.
- A redirect to the requested domain itself would loop, it gets 421 and counts as blocked.

### `webhooks[]`

| Field | Default | Meaning |
|---|---|---|
| `name` | required | Unique |
| `url` | required | Target of the `POST` |
| `headers` | `{}` | For example `X-API-Key` for KNot. Without `Content-Type` Kovexy sends `application/json` |
| `template` | every placeholder as JSON | `{{event}}`, `{{subject}}`, `{{body}}`, `{{time}}`, `{{domain}}`, escaped for JSON |
| `events` | all | `certIssued`, `certFailed`, `backendDown`, `backendUp`, `ipBanned`, `adminLoginFailed`, `configChanged`, `configInvalid`, `databaseReplaced`, `adminUnavailable`, `adminAvailable` |
| `bundleWindow` | `"60s"` | `ipBanned` and `adminLoginFailed`: the first is sent at once, more within the window as one message |

Delivery is tried three times, with 1 and 3 seconds in between.

### `limits`

| Field | Default | Meaning |
|---|---|---|
| `backendConnectTimeout` | `"3s"` | Time to connect to a backend |
| `backendKeepAlive` | `"2m"` | An unused backend connection stays open this long for the next request |
| `backendResponseTimeout` | `"10m"` | Time for the response headers after the request body was sent, then `504`. `"0s"` is off |
| `clientIdleTimeout` | `"5m"` | A visitor connection without traffic is closed |
| `maxRequestHeaderBytes` | `16384` | Larger request headers get 431 |
| `maxConnections` | `10000` | Open connections on the proxy ports in total, `0` is unlimited |
| `maxConnectionsPerAddress` | `256` | Per address, IPv6 per /56, `0` is unlimited. Loopback and `trustedProxies` are not limited |
| `maxAcceptsPerSecond` | `0` (off) | New connections per second, shared by everybody |

- Running downloads, server-sent events and WebSockets are never cut by `backendResponseTimeout`.
- Waiting for a backend whose answer has not started does not count as idle for `clientIdleTimeout`.
- `backendKeepAlive`: WebSockets and health checks always get a connection of their own. A backend that closes a
  connection right after an answer without `Connection: close` can make the next request on it fail with 502, Kovexy
  does not repeat it. Common servers announce it.
- WebSocket frames: at most 1 MiB from visitors, 16 MiB from backends. At most 128 WebSockets at once, 16 per address,
  more get 503. A WebSocket without traffic for 60 minutes is closed.

Fixed limits against visitors who send slowly on purpose (Slowloris), not configurable:

- An HTTP/1.1 request header must be complete within 60 seconds after the connection opened and after every
  response. A kept-alive connection without a next request closes after these 60 seconds too. Running requests are
  never cut by it. HTTP/2 is left to Jetty's own timeouts.
- A request body must arrive at 512 bytes per second on average at least (about 4 kbit/s). A short stall does not
  count.

Fixed limits against visitors who do not read their answers, not configurable:

- At most 64 requests per address (IPv6 per /56) are forwarded to a backend at once, one more gets 503. Loopback is
  exempt.
- HTTP/2: at most 32 streams per connection. A response whose data the visitor does not take for 30 seconds is cut.
  A quiet response is cut only after `clientIdleTimeout`.

### `retention`

| Field | Default |
|---|---|
| `accessLog` | `"60d"` |
| `hourlyStats` | `"30d"` |
| `audit` | `"60d"` |
| `securityEvents` | `"60d"` |

- Daily statistics are kept forever.
- The daily top lists of IP addresses are personal data and go with `accessLog`.
- Response time histograms (for the percentiles) go with `hourlyStats`.

### `accessProfiles[]`

A domain or route uses a profile by name. A route with its own profile replaces the one of the domain completely.

Checks in this order: block lists, allow lists, exploit filter and trap paths, rate limit, allowed methods, captcha,
Basic Auth. A refused visitor sees a neutral page, the reason goes to the access log and the security events.

| Field | Default | Meaning |
|---|---|---|
| `name` | required | Unique |
| `denyIps` | `[]` | IPs and CIDR ranges that get 403 |
| `denyCountries` | `[]` | ISO 3166 codes that get 403, only when the country is known |
| `allowIps` | `[]` | If this or `allowCountries` is set, only matching visitors get in. Never banned by a trap path |
| `allowCountries` | `[]` | Like `allowIps`. An unknown country is not on it |
| `allowLocal` | `false` | Private and loopback addresses get in despite the allow lists |
| `exploitFilter.commonExploits` | `false` | Patterns of Nginx Proxy Manager against query and user agent |
| `exploitFilter.aiBots` | `false` | AI crawlers by user agent, see below |
| `exploitFilter.response` | `"forbidden"` | `"forbidden"` (403), `"notFound"` (404), `"badRequest"` (400), `"drop"` (empty 204, connection closed) |
| `trapPaths.enabled` | `false` | Bans whoever calls a trap path, for all domains. At most 10000 bans at once, above that a trap path only refuses |
| `trapPaths.paths` | 15 typical scanner targets | Path prefixes |
| `trapPaths.banDuration` | `"1h"` | IPv6 per /64 |
| `rateLimit.requestsPerSecond` | required if set | Per IP and profile, one second windows, more get 429 |
| `rateLimit.ipv6Prefix` | `64` | IPv6 counts per prefix |
| `allowedMethods` | `[]` (all) | Others get 405. `TRACE` and `TRACK` are always refused and not allowed here. Checks the HTTP method only, an app that takes the method from `X-HTTP-Method-Override` or a `_method` field is not covered |
| `basicAuth.users` | required if set | `{ "name": "...", "hash": "..." }`, bcrypt or Argon2id (at most 64 MiB). The admin UI hashes the password |
| `basicAuth.realm` | `"Restricted"` | |
| `basicAuth.exceptions` | `[]` | `{ "pathPrefix": "/public" }` or `{ "cidr": "192.168.1.0/24" }` |
| `captcha.sessionDuration` | `"1h"` | `1m` to `30d`, per profile and domain |
| `captcha.protectedPaths` | `[]` (all) | Path prefixes that ask for the captcha |
| `captcha.exceptions` | `[]` | Like `basicAuth.exceptions` |
| `captcha.siteKey`, `captcha.secretKey` | required if set | Keys of the Google reCAPTCHA site |
| `captcha.recaptchaVersion` | `"v2"` | `"v2"` (checkbox) or `"v3"` (invisible) |
| `captcha.recaptchaScore` | `0.5` | Lowest v3 score that passes |

Good to know:

- An address in `allowIps` is also not stopped by an existing ban on a domain and route with this profile.
- An IP of unknown country (no country data, private addresses) only gets in through `allowIps` or `allowLocal`.
- The exploit filter has no captcha answer on purpose, a crawler could solve it.
- A trap path request that a browser sends for another site is only refused, not banned. A route with
  `match: "exact"` for exactly that path disarms the trap.
- After a successful Basic Auth login the `Authorization` header is removed, the password never reaches the backend.
  Any password length works, below 12 characters the admin UI shows a hint.
- A solved captcha is kept in memory, a restart asks once more.

#### AI crawler list

`exploitFilter.aiBots` uses the list of ai.robots.txt shipped with Kovexy (updated with every release), changed by the
top level `aiCrawlers` for every profile:

| Field | Default | Meaning |
|---|---|---|
| `aiCrawlers.add` | `[]` | Extra user agent parts that count as AI crawler |
| `aiCrawlers.ignore` | `[]` | Names of the shipped list that no longer count |

- A name counts anywhere in the user agent, case does not matter.
- At most 200 characters per entry, 1000 entries in all.
- The Access page edits both lists and shows the shipped one.

#### Captcha

- The captcha is Google reCAPTCHA. A visitor without a valid captcha cookie sees a neutral check page with 403.
- The page posts to `/.kovexy/captcha/verify` on the same domain and goes back to the requested address.
- The answer is checked at Google from the server, which sends visitor data to Google.
- Only the captcha page allows Google's scripts and frames in its content security policy.
- `/.kovexy/` belongs to Kovexy on every domain and never reaches a backend. The rate limit of the profile counts it
  too.

Kovexy puts no login in front of apps. Apps protect themselves or sit behind Basic Auth. The user headers of forward
auth tools (`X-Forwarded-User`, `Remote-User`, `X-Auth-Request-User` and their relatives) are removed from every
request, see docs/security.md "Headers".

### Country data

- Kovexy downloads `user-country` (IPv4 and IPv6, about 26 MB) from https://github.com/sapics/ip-location-db to
  `<dataDir>/geo/`. It is never part of the JAR.
- Once a week (plus up to 6 hours at random) it checks the published SHA-256 sums and downloads only on a change.
  Every file is checked against its sum and loaded once before it replaces the stored one, a file that does not load
  leaves the old data in use.
- A failed check is repeated after an hour. Access, Country data, "Update now" checks at once.
- Stored data is read before the proxy ports open, so a restart has no gap.
- Without data (first start, failed download) every country is unknown: blocked countries block nobody, allowed
  countries let nobody in, IP rules still apply. The status page warns.
- The statistics use the data too, so it is loaded even without country rules.
