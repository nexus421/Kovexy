# Listening ports when adding a backend

Short design, agreed with the user on 30.11.2026.

## Intent

When the admin adds a backend, the form shows which ports already listen on the host, which of them a backend
already uses and which are new. One click takes a port into the form and says what answers there. A small bonus, not
a feature of its own. It replaces a little of the removed Incus discovery: the user publishes Incus containers through
proxy devices (`incus config device add ... proxy`), which listen on the host, and runs fat JARs on the host.

## Goals

- In `/backends/new`, a folded section "Listening ports on this host" under the server table: address, port, user,
  and either a button "Take" or "in backend <name>".
- "Take" fills the first empty server row (address, HTTPS) and probes only that port: HTTP with the page title (or
  status and `Server` header without HTML), HTTPS with a hint when the certificate is self signed or does not name the
  address, or "does not answer with HTTP".
- Works as `DynamicUser` without root, no scan, no traffic until the click.

## Non-goals

- No list on the edit page of a backend, only when adding one.
- No overview page, no statistics, no "what bypasses Kovexy" view (false alarms, the firewall is invisible to Kovexy).
- No container network: ports inside Incus containers that are not forwarded to the host, and proxy devices with
  `nat=true`, are not visible. Accepted.
- No process names (they need root).

## Anti-goals

- Kovexy never sets `skipCertVerify` on its own.
- The probe is no general network tool: it only reaches ports that are in the current list.

## Approaches

| | Approach | Trade-off |
|---|---|---|
| **A (picked)** | "Take" is a submit button with its own `formaction`. Kovexy probes, fills the first empty row and renders the form again, nothing is saved | No JavaScript, reuses the pattern of refused forms that keep their fields. Costs a full page load, an anchor brings the view back |
| B | htmx swaps only the server table | Smoother, but a second way to render the form and the table state has to be sent along |
| C | Own page with links to `/backends/new?address=...` | Simplest, but not where the backend is added, and typed fields are lost |

## Decided with the user

- Source: `/proc/net/tcp` and `/proc/net/tcp6`, sockets in state LISTEN.
- Probe only on click.
- Hidden: Kovexy's own ports (listeners, admin UI, watchdog probe port) and SSH (port 22).
- User column: the name if it resolves, else the UID.
- Only on `/backends/new`.

## Calls made for the builder (correct if wrong)

- A socket on `0.0.0.0` or `::` is taken as `127.0.0.1:<port>` or `[::1]:<port>`, a socket on a specific address as
  that address. The same port on IPv4 and IPv6 any address shows once.
- "in backend <name>": a backend server whose port matches and whose host is a loopback address, `localhost` or the
  socket's own address.
- Probe: a TLS handshake first (trust-all, to tell a self signed certificate apart), then plain HTTP `GET /`. Plain
  first would call an nginx TLS port HTTP, it answers plain text with an HTTP 400. Timeout 3 seconds, at most 64 KiB read, redirects not followed, the title shown as text.
- The probe endpoint takes the port from the posted form and refuses one that is not in the current list.
- Parser and probe in their own small file outside `web/`, unit tests with sample lines of `/proc/net/tcp` and
  `tcp6` (hex, little endian) and probes against a plain, a self signed TLS and a non-HTTP test server.
- Help text in `web/Help.kt`, every text in `de.json`, docs in `docs/usage.md`.

## Left to the builder

File and function names, the exact layout of the folded section, the wording of the probe results.
