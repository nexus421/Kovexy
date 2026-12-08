# One name per domain, "Domains" card on the status page

Short design, agreed with the user on 07.12.2026, implemented on 08.12.2026.

## Intent

- Like Zoraxy: see per domain on the status page how many requests came in during the last 24 hours and how many
  of them reached the backend, next to the certificate state.
- The user runs one domain with about 10 subdomains, each its own entry with its own backend.
- A domain entry with several names (`names`) splits one count across several certificates. Several names per
  entry bring nothing that several entries cannot do, so they go.

## Goals

- **One name per domain:** `DomainConfig.names: List<String>` becomes `name: String`. Every domain has exactly one
  certificate and one statistics key.
- **Status card "Domains"** instead of "Certificates", one row per enabled domain:
  - Domain, linked to `/domains/<index>`
  - Certificate state (existing `certificatePill`)
  - Valid until, date only
  - Incoming (24 h)
  - Forwarded (24 h)

## Non-goals

- No conversion of old configs. `"names"` is refused at startup (`ignoreUnknownKeys = false`), the admin edits
  `kovexy.json` by hand. Breaking change, named in the release notes.
- No change to the certificate tile at the top or to `/certificates`.
- No disabled domains in the card (they have no certificate and no traffic).
- No chart, no other time range than 24 h.

## Anti-goals

- Numbers that do not add up: "Forwarded" must count only requests that really went to a backend.

## Approaches (for several names per entry)

- **Picked: one name per domain.** Simplest model, statistics and certificate always match 1:1. Cost: two names
  that show the same thing need two entries with the same routes (rare, `www` usually only redirects).
- One row per entry with the worst certificate state: keeps `names`, but the card has to merge certificates.
- One row per name: counts would repeat or stay empty across rows.

## Counting

- Incoming = `requests` of the hourly statistics (`stats_hourly`) from the start of the current hour minus 23 hours.
  Statistics count every request, also of domains with `accessLog = false`.
- Forwarded must not be `requests − blocked − redirected`: routes with `static`, `redirect` or `deny` targets and
  requests without a matching route never reach a backend.
- **New column `forwarded`** in `stats_hourly` and `stats_daily`: `Counter.add` counts it when `record.backend` is
  not empty (`ProxyHandler.forward` sets it). A backend that does not answer (502) still counts as forwarded.
- Existing databases get the column through the existing `addMissingColumns` list (one line per table, like
  `blocked`). Counts start at 0 with the update, the first 24 hours show too few forwards. Accepted.

## Places to change

- `config/KovexyConfig.kt`: `DomainConfig.name`, KDoc.
- `config/ConfigValidation.kt`: one name, valid DNS name, unique across domains (instead of `names` checks).
- `proxy/Routing.kt`: `CompiledDomain.name = config.name`, `byDomain` keyed by `name`.
- `web/DomainRoutes.kt`: one text field `name` instead of the text area, list and title show the name.
- `web/AccessLogRoutes.kt`, `web/StatisticsRoutes.kt`, `web/AccessRoutes.kt`, `web/DyndnsRoutes.kt`: `names.first()`
  / `flatMap { names }` become `name`.
- `web/Help.kt`: help text `name` instead of `names`.
- `stats/Storage.kt`, `stats/AccessLog.kt`: column `forwarded`, `StatsRow.forwarded`, comment on `site` ("the name of
  the domain").
- `web/StatusRoutes.kt`: card "Domains" with the five columns, date without time (small helper next to
  `formatTimestamp` in `Common.kt`).
- `i18n/de.json`: new and changed texts ("Domains", "Incoming (24 h)", "Forwarded (24 h)", "Domain name", hint).
- `kovexy.example.json`: `example.com` and `www.example.com` become two entries, `www` with a redirect route.
- Docs: `configuration.md`, `deployment.md`, `usage.md`, `security.md`, `performance.md` where they show `names`.
- Tests: about 35 test files build `DomainConfig(names = ...)`, they become `name = ...`.

## Tests

- Status card: forwarded counts only requests with a backend (backend route, static route, deny, blocked request,
  HTTPS redirect: only the first counts).
- 24 h window: a request 25 hours ago does not count, one 23 hours ago does.
- Config with `"names"` is refused with a clear error.

## Left to the builder

- Column labels and the exact date format (follow `formatTimestamp`'s zone and style).
- Order of the rows: alphabetical by name.
- Layout (decided with the user while building): five columns do not fit half the page even at 1440 px, so every
  card of the status page is full width, one below the other: Domains, Backends, Blocked today, Latest errors.
