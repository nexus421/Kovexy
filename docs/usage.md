# Using Kovexy

## The admin UI

- Four groups in the navigation: Overview, Routing, Protection, System. On a phone the button "Menu" opens it.
- The small question mark next to a field explains it: what it is, what a change does, what is recommended.
- Long forms fold their sections away. The Save button stays at the bottom of the window.
- Language (English or German) under Settings, Admin UI. It applies at once.

| Page | What it does |
|---|---|
| Status | Is everything fine? Four colored tiles with the reason, below domains (certificate, valid until, requests in and forwarded to a backend in the last 24 hours), backends, blocked requests and errors of today. Reload it for current values |
| Statistics | Requests, blocked requests, errors and response times per domain, charts for 24 hours up to 365 days, top lists |
| Access log | The latest requests, filtered by domain, status or text. Blocked requests show why |
| Domains | Domains with their target (backend, static files or redirect), access profile and headers |
| Backends | The servers behind the proxy, with health check |
| Certificates | State and expiry per domain, "Renew now", ACME settings |
| Fallback | The answer for unknown domains |
| Access | Access profiles: IP and country rules, exploit filter, trap paths, rate limit, Basic Auth, AI crawlers |
| DynDNS | Routers that report their current IP, see [DynDNS](#dyndns) |
| Security | Active bans with "Lift", the latest security events |
| Webhooks | Targets for events, with a preset for KNot and a test message |
| Audit | Who changed what and when, with a diff, secrets as `***` |
| Settings | Login, password, sessions, admin port, trusted proxies, limits, retention, backup and restore |

Good to know:

- **Status tiles:** green is fine, yellow is worth a look, red is a problem. Backends turn red when one is down,
  certificates when one fails (yellow within 14 days of expiry or while one is issued), server errors yellow from the first and red from 1 %
  of the requests. Every tile links to the page behind it.
- **Domains:** "Add security headers" adds HSTS, `nosniff` and a referrer policy to the domain. "Nothing yet" as
  target answers every request with 404.
- **Access log and statistics:** your own address is marked "you". Not through an SSH tunnel, there every local process
  would match.
- **Access log, own admin requests:** a switch, on by default, hides your own requests to the domains of the admin UI
  (matched by your current address). Others on those domains and your requests to other domains stay. The switch is
  not stored, every visit starts with it on. Through an SSH tunnel there is nothing to hide and no switch.
- **Access:** a name on the AI crawler list blocks every user agent that contains it, case does not matter. The page
  lists the most frequent user agents of the last 7 days to copy from.
- **Lists** (IPs, paths, names) are chips: Enter adds one, × removes it. Without JavaScript they are plain text fields
  with one entry per line.
- **Saving:** every save is checked, applied at once and logged. If the configuration changed meanwhile (another tab,
  an edit of the file), the save is refused and the page asks to reload.
- As long as only a password protects the admin UI, every page shows a warning.

## How a request is handled

In this order:

1. Port 80 answers `/.well-known/acme-challenge/` at once.
2. Banned addresses get 403 on every domain. Except an address the access profile names in `allowIps`.
3. A `Host` that does not match the requested name gets 400.
4. Plain HTTP gets `308` to HTTPS. Port 80 never reaches a domain.
5. The domain is chosen by name, unknown names go to the fallback.
6. Kovexy's own paths under `/.kovexy/` answer 404 and never reach a backend.
7. The access profile of the domain. It also runs on a domain without target, so a trap path fires on any domain.
   Basic Auth exceptions and trap paths see the decoded and cleaned path, so `/public/../x` cannot use an exception
   for `/public`.
8. Request headers, then the target of the domain with the path unchanged, then the response headers. A domain
   without target answers 404.
9. Access log and statistics, written in the background.

## Backends

- A backend is one server with one address. No load balancing, a homelab does not need it.
- Requests always go to the backend, even when it is marked down. A restarted service is reachable again at once.
- Not reachable: the visitor gets a neutral 502 page and the backend is marked down. Without an active health check it
  is tried every 30 seconds.
- Active health check (`healthCheck.path`): a `GET` every `interval`. A wrong status marks it down, one good answer up.
- No response headers within `limits.backendResponseTimeout` (10 minutes): the visitor gets 504. The time starts once
  the request body is sent. A running download or stream has no limit.
- A visitor who leaves early is logged as 499 `client gone`, not as a backend error.
- A broken or cut off request body is logged as 400 `bad request body`, an upload that stalls for `clientIdleTimeout` as
  408 `upload too slow`.
- A backend that breaks off in the middle of an answer is logged as `backend aborted`. The answer breaks off at the
  visitor too, so half a download never looks complete. Before the first byte of the body the visitor gets 502.
- Up and down go to the webhook events `backendDown` and `backendUp`.
- **WebSockets** work without a setting. A refused handshake passes its status (403 for example), one without an answer
  gets 504 like any other request. A WebSocket without any traffic for 60 minutes is closed, after a config change open
  ones close after `webSocketCloseDelay`. When the backend goes away the visitor's connection is closed at once, so the
  app in the browser can reconnect.
- **"Add backend" lists the ports that listen on this host**, read from `/proc/net/tcp`:
  - "Take" checks what answers there (HTTPS first, then HTTP) and fills in the form. Nothing is saved until "Save".
  - Kovexy's own ports and SSH are hidden. `0.0.0.0` is offered as `127.0.0.1`.
  - A self-signed certificate gets a warning, Kovexy never ticks "Any certificate" itself.
  - Incus containers show up when a proxy device forwards their port to the host.

## Certificates

- Every enabled domain gets its own certificate from Let's Encrypt.
- Renewal in the last third of the lifetime, checked every 10 minutes. "Renew now" starts at once.
- After a failure Kovexy waits 1, 2, 2, 5, 10 minutes and so on, up to 6 hours, for at most 30 days, like Caddy. While
  it fails, retries run against Let's Encrypt staging first, so the production limits are not hit.
- Unknown names and clients without SNI get a self-signed fallback certificate.
- Certificates of removed domains stay until they expire, so a domain that comes back reuses its certificate. Expired
  ones are deleted.

## DynDNS

Routers that speak dyndns2 (FRITZ!Box, OPNsense, ddclient) report their current IP to Kovexy. Kovexy adds it to the
allow list of the access profiles you choose. A service stays reachable from home although the IP changes, without
an external DynDNS provider.

1. Add a domain and tick "Use for DynDNS", for example `dyndns.example.com`. It answers only `/nic/update`.
2. Under DynDNS add a client with a name and its access profiles. The password is shown **once**, together with the
   settings for the FRITZ!Box (*Internet, Permit Access, DynDNS, User-defined*) and other clients.
3. Put the settings into the router. It now reports every change of its IP.

Rules:

- **One client per device.** A second device with the same client overwrites the addresses of the first.
- A device that sends IPv4 and IPv6 in separate requests (pfSense "Custom" and "Custom (v6)") gets two clients.
- Each update replaces all addresses of that client.
- Accepted: a public IPv4 address, a global IPv6 address or prefix from /48 to /128. Without a parameter the source
  address counts. Parameters: `myip` (comma separated, FRITZ!Box `<ipaddr>,<ip6lanprefix>`), `myipv4`, `ip`,
  `myipv6`, `myip6`, `ipv6`.
- A lost password is replaced with "New password". An address reported with the old password no longer counts,
  until the router reports with the new one the client adds no address.

| Answer | HTTP | Meaning |
|---|---|---|
| `good <ip>` | 200 | Addresses changed and are on the allow lists |
| `nochg <ip>` | 200 | Same addresses as before |
| `badauth` | 401 | Wrong name or password |
| `badrequest <reason>` | 400 | Invalid or private address, broken query |
| `badrequest` | 405 | Another method than `GET` |
| `911` | 500 | Could not be stored, nothing changed |

Watch out:

- A profile that DynDNS clients use is **closed** while none of them has reported an address and the profile has no
  `allowIps` of its own. Its countries and "Allow local addresses" still let their visitors in.
- A profile **without** clients and with an empty allow list lets everybody in. Deleting the last client of such a
  profile opens it, the page warns before that.
- Do not give the DynDNS domain itself a profile with an allow list. The routers would be locked out.

Every request to `/nic/update` is in the access log, a wrong password as 401.

### Update a DNS record

A client can have one request that Kovexy sends when its address changed, for example to a DNS provider. Kovexy knows no
provider, you fill in what its API expects. On the page of the client, "Request after an IP change":

| Field | Example for Hetzner DNS |
|---|---|
| Method | `POST` |
| URL | `https://api.hetzner.cloud/v1/zones/example.com/rrsets/home/A/actions/set_records` |
| Headers | `Authorization: Bearer {{token}}` |
| Body | `{"records":[{"value":"{{ipv4}}"}]}` |
| Token | an API token with write access |

The example sets the A record of `home.example.com`. The record must exist already, Hetzner only overwrites it.

- `{{ipv4}}` and `{{ipv6}}` are the reported addresses, `{{token}}` is the token. They work in the URL, in headers and in
  the body and are escaped for the place they stand in.
- `{{ipv6}}` is what the router reports, usually a prefix like `2001:db8:1200::/56`. That is no value for an AAAA record.
- The preview shows the finished request without the token. "Send now" tries it once and shows the answer if it failed.
- The router does not wait for the request, and the allow lists do not depend on it.
- Only a new address or a changed request is sent. An answer from 200 to 299 is a success, whatever its text says.
- No connection, 408, 409, 423, 429 and 5xx are tried again after 10 seconds, 30 seconds, 2 and 5 minutes. After five
  attempts, or at once after any other answer, Kovexy gives up and sends the webhook event `dyndnsRequestFailed`,
  once per address and request. It starts again when the client reports or the request is changed.
- An address the request needs but the router did not report: nothing is sent, the record stays as it is.

Good to know:

- **More names:** one request per client is enough. Point further names at the updated one with a CNAME record.
- **Give the token as little as possible.** Most providers cannot limit a token to one record. At Hetzner it is valid for
  a whole project, so put the domain into a project of its own. Safest is a second domain only for this, with a CNAME
  from the real name to it.
- **Not with Kovexy behind the same router.** After a change the name of the DynDNS domain still points at the old
  address, so the router cannot reach Kovexy to report the new one. It works when Kovexy runs somewhere else, for
  example on a VPS.

An AI can write the request for you. It never needs the token:

```text
Write a HTTP request that sets the A record home.example.com at <provider>. Give me five fields:
method (GET, POST, PUT or PATCH), URL (https), headers (one per line, "Name: value"), body, and where I get the token.
Use exactly these placeholders: {{ipv4}} for the new address, {{ipv6}} for the IPv6 prefix, {{token}} for my API token.
JSON values need quotes around a placeholder. The host of the URL must be fixed. No curl, no scripts, one request only.
Never ask me for the token.
```

## Backup

- Settings, Backup downloads a ZIP with `kovexy.json` and the certificates, optionally the database.
- **It is not encrypted and holds the private keys.** Keep it safe.
- The ZIP is written to the data directory first and sent once it is complete, so it needs free space for a moment. If
  anything cannot be read or written, the page shows the error and there is no download.
- Restore checks the whole ZIP first. Then the current state is saved to `<dataDir>/backups/restore-<time>.zip`,
  everything is replaced and applied at once. Without a complete restore point nothing is replaced.
- A restore with database ends every admin login, also your own.

## Login

The login mode is chosen under Settings:

- **Password only:** every page warns about it.
- **OIDC only:** Kovexy sends the browser to the provider. Register `<publicUrl>/auth/callback` as callback URL and
  restrict the client to a group. `allowedSubjects` is an optional second barrier.
- **OIDC, then password:** the password as a second barrier in case the provider has a hole.

A login of the last 10 minutes is needed for: changing the login settings, changing the session lifetime, changing the
password and restoring a backup. After a longer session Kovexy asks you to log in again first.

If the provider is down, `java -jar kovexy.jar login-mode=password` on the server switches back.
