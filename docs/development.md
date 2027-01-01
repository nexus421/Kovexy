# Development

- Kotlin 2.5.0 on the JVM, Gradle wrapper.
- Toolchain Amazon Corretto 25, bytecode 21, so the JAR also runs on the OpenJDK 21 of Debian 13.
- Code, KDoc and docs are English. The German concept lives outside the repository.
- The build has no compiler warnings. Look at every new one: fix the cause or, if it is wrong, change that one place, no
  switch for all of them. `quietly { }` is for failures nobody can do anything about.

## Build and test

```bash
./gradlew build shadowJar
```

The fat JAR is `build/libs/kovexy.jar`.

The tests use real ports. A small Ktor CIO server plays the backend, requests go over plain sockets and TLS with SNI.
They cover, among others:

- **Proxy:** routing, headers, redirects, static files, fallback, health checks, HTTP/2 (needs `curl`), WebSockets,
  large uploads and downloads streamed, backend connections reused, requests that break off on either side.
- **TLS:** a certificate per domain and the fallback, swaps under load, renewal backoff, only AEAD cipher suites.
- **Protection:** IP lists, profiles per domain, trap paths, exploit filter, AI crawlers, rate limit, Basic Auth,
  connection limits, forged address headers, slow visitors.
- **Admin UI:** guards and forms, OIDC against a mock provider, login lockout, fresh login, backup and restore,
  audit diff without secrets, every page in German.
- **Live changes:** admin port moved, limits changed, an invalid file changing nothing.

### ACME with Pebble

`PebbleAcmeTest` issues a real certificate through HTTP-01 against [Pebble](https://github.com/letsencrypt/pebble),
never against Let's Encrypt. Without Pebble it is skipped.

```bash
KOVEXY_PEBBLE=/path/to/pebble ./gradlew test --tests '*PebbleAcmeTest*'
```

- The test domain must resolve to 127.0.0.1, by default `kovexy.localhost`. Another one with `KOVEXY_PEBBLE_DOMAIN`.
- `pebble` must be the ACME test server, not Canonical's service manager of the same name.
- CI installs a pinned version (`.github/workflows/build.yml`) and maps `kovexy.localhost` in `/etc/hosts`.

### Fuzz tests

`fuzz/ParserFuzzTest` fuzzes the parsers on the proxy path with [Jazzer](https://github.com/CodeIntelligenceTesting/jazzer):
paths and prefix stripping, path encoding, IP literals, CIDR ranges, `Host`, `X-Forwarded-For`, the config parser,
Basic Auth and text cleaning. Each test checks that nothing throws and that an invariant holds, for example that a
normalized path has no `..` segment.

- `./gradlew test` replays only the stored inputs under
  `src/test/resources/bayern/kickner/kovexy/fuzz/ParserFuzzTestInputs/<method>`, in a few seconds.
- Real fuzzing runs one test at a time, two minutes each:

```bash
JAZZER_FUZZ=1 ./gradlew test --rerun --tests 'bayern.kickner.kovexy.fuzz.ParserFuzzTest.normalizedPath'
```

- A finding is written into that directory. Committed, it is part of every test run from then on.
- In CI the workflow `fuzz.yml` fuzzes every test for two minutes in parallel, on every push to `master` and by hand. A
  finding fails its job and comes as artifact `fuzz-finding-<test>`, put it into the directory above and commit it.
- The config parser gets random text, so it mostly tests JSON errors, not deep validation.

## Run locally

```bash
./gradlew devRun
```

- Proxy on 18080 (plain) and 18443 (TLS), admin UI on `http://localhost:18000`.
- Login through the mock OIDC provider on 18001: pick a user, no password. The password `kovexy dev password only` is
  set too, for switching the login mode.
- Two demo backends behind `http://app.localhost:18080` with the access profile `demo-protection`.
- Data in `build/dev`, delete it to start over.
- ACME runs against Let's Encrypt staging and fails, nobody can reach the machine. That is expected.

## Release

1. Bring `develop` to `master`.
2. Wait until the workflow `Fuzz` passed, about five minutes.
3. Publish a release on GitHub with the tag `v<version>` from `build.gradle.kts`.

The release workflow checks the tag, runs the tests, builds `kovexy.jar` and attaches it with its SHA-256 sum.

## CI permissions

- Every workflow builds with `contents: read`. No plugin, dependency or test gets a token that can push.
- Only two small jobs may write, each after a passed build: the dependency graph for Dependabot in `build.yml`
  (pushes to `master` only) and attaching the JAR in `release.yml`.
- Actions are pinned by commit SHA.
- The Gradle wrapper checks its download against `distributionSha256Sum`. After a Gradle update take the sum from
  `https://services.gradle.org/distributions/gradle-<version>-bin.zip.sha256`, then
  `./gradlew wrapper --gradle-version <version> --gradle-distribution-sha256-sum <sum>` writes both.
- Every dependency and plugin is checked against its SHA-256 sum, see [Updating dependencies](#updating-dependencies).

## Fat JAR check

```bash
unzip -p build/libs/kovexy.jar META-INF/services/org.slf4j.spi.SLF4JServiceProvider
```

must print `bayern.kickner.klogger.slf4j.KloggerServiceProvider`, Jetty logs through SLF4J.

## Updating dependencies

- Versions are pinned in `gradle.lockfile`.
- The SHA-256 sum of every file Gradle downloads is in `gradle/verification-metadata.xml`. A missing or different sum
  stops the build with "Dependency verification failed".

After changing a version in `build.gradle.kts` (dependency, plugin or the BouncyCastle BOM), one command writes both
files:

```bash
./gradlew --refresh-dependencies --write-verification-metadata sha256 --write-locks dependencies
```

- `--refresh-dependencies` is needed. With a warm cache Gradle leaves out BOM and parent POM files, the build passes
  locally and fails in CI.
- Then run the build and commit both files.
- Sums of old versions stay and do no harm. To clear them, delete the `<components>` entries and run the command
  again.

"Dependency verification failed" without a version change:

- A **different** sum: do not regenerate. Compare with the checksum file next to it in the repository (`.sha256`, at
  least `.sha1`) and find out why it changed.
- **No** sum yet (usually a BOM or parent POM a warm cache skipped): run the command above, then compare each new sum
  with the file downloaded directly from Maven Central before committing.
- **Only in the IntelliJ sync:** IntelliJ also loads the sources of the Kotlin that Gradle itself embeds (see
  `./gradlew --version`), and with them POM files the command above never resolves, such as `kotlin-reflect`. Add
  their sums by hand after comparing with Maven Central. Expect this after every Gradle update.

Trusted without a sum (`<trusted-artifacts>`):

- `-sources.jar` and `-javadoc.jar`, only the IDE downloads them. Without this exception the IntelliJ sync fails.
- `gradle-<version>-src.zip`, the sources of Gradle itself, which the IntelliJ sync downloads for the build script.
- `org.gradle:github-dependency-graph-gradle-plugin`, loaded by the pinned action `dependency-submission`. A sum would
  break that job on every update of the action.

## Project layout

| Package | Content |
|---|---|
| `bayern.kickner.kovexy` | `Main.kt` (command line), `Kovexy.kt` (wiring, live apply), `Common.kt`, `OutgoingRequests.kt` (Kovexy's own requests to the outside), `UpdateCheck.kt`, `Watchdog.kt` (systemd watchdog) |
| `config` | Data model, validation, `ConfigStore` (atomic writes, backups, file watcher), network helpers |
| `tls` | `DynamicKeyManager`, `CertStore`, `CertificateManager` (renewal, backoff), acme4j issuer |
| `proxy` | Jetty server and connectors, routing table, `ProxyHandler`, backend state, health checks, WebSocket relay, headers |
| `site` | Static files, neutral pages |
| `web` | Admin UI: guards, layout, pages, SVG charts |
| `auth` | Password hashing, sessions, login lockout |
| `stats` | SQLite through Exposed, access log and statistics writer |
| `notify` | Events and webhooks |
| `access` | Access profiles: country data, exploit patterns, rate limit, bans, Basic Auth |
| `dyndns` | DynDNS: address rules, state file of reported addresses and merged allow lists, the `/nic/update` endpoint, the request after an address change with its retries |
| `host` | The host itself: listening sockets from `/proc/net/tcp` and `tcp6`, probe of one port |
| `audit` | Audit log, security events, config diff |
| `backup` | Backup and restore |

## Endpoints of the admin UI

| Path | Purpose |
|---|---|
| `GET /login`, `POST /login`, `POST /logout` | Login |
| `GET /auth/start`, `GET /auth/callback` | OIDC login, public |
| `GET /` | Status page |
| `/statistics`, `/statistics/chart.svg` | Statistics and charts |
| `/access-log` | Access log |
| `/domains`, `/domains/{i}` | Domains with their target |
| `/backends`, `/backends/{name}`, `POST /backends/new/take` | Backends, taking a listening port into the form |
| `/certificates`, `POST /certificates/acme`, `POST /certificates/renew` | Certificates |
| `/fallback` | Fallback |
| `/access`, `/access/{name}`, `POST /access/ai-crawlers`, `POST /access/geo-check` | Access profiles, AI crawler list, country data |
| `/dyndns`, `/dyndns/{name}`, `POST /dyndns/{name}/password` | DynDNS clients |
| `POST /dyndns/{name}/request`, `.../request/send`, `.../request/delete` | The request after an address change |
| `/security`, `POST /security/lift` | Bans and security events |
| `/webhooks`, `/webhooks/{name}`, `POST /webhooks/{name}/test` | Webhooks |
| `/audit` | Audit log |
| `/settings`, `POST /settings/login`, `POST /settings/password`, `POST /settings/backup`, `POST /settings/restore`, `POST /settings/sessions/end-others` | Settings |
| `GET /healthz`, `/static/*` | Public |

Every list has `/new` and every item `POST .../delete`. On every proxied domain Kovexy owns `/.kovexy/`, nothing
lives there today and every path answers 404.

## Verification status

| What | How |
|---|---|
| Proxy, TLS, WebSocket, HTTP/2, live changes, admin UI | Integration tests with real ports |
| Parsers on the proxy path | Fuzz tests, regression run in every build, real fuzzing in CI |
| ACME issuance | `PebbleAcmeTest`, only with Pebble installed |
| UI at desktop and phone width, light and dark | Checked in the browser with `devRun` |
| 10000 idle TLS connections | Load test: about 90 MB heap, the 10001st connection is closed |
| Throughput, latency, memory | Measured against Zoraxy, see [Performance](performance.md) |
| Real Let's Encrypt | Certificates issued on a real server, the automatic renewal has not come up yet |
| Long running operation | Test on a real server is running |
| Real OIDC provider | Not tested yet |

## Languages of the admin UI

- English is built in. Every text of the admin UI goes through `t("English text")` (`i18n/I18n.kt`) or a layout helper
  that does it (`pageHeader`, `card`, `fold`, `pill`, the field helpers, `helpButton`).
- Values as `{0}`, `{1}`: `t("{0} entries", count)`.
- Another language is a dictionary `src/main/resources/i18n/<code>.json` (English text to translation) plus an entry in
  `LANGUAGES`. A text without an entry shows in English.
- The English text is the key. Changing it needs the same change in every dictionary.
- Logs, configuration errors, webhook texts, the docs and everything visitors see stay English, without `t(...)`.
- `TranslationsTest` renders every page in German. It fails for a missing translation, for a `t(...)` missing in the
  dictionary and for a lost placeholder. With `KOVEXY_COLLECT_TEXTS=/tmp/texts.txt` it writes the missing texts to
  that file instead, to start a new language.

## Icons

- Material Symbols Rounded (weight 400, grade 0, optical size 24) as inline SVG, no icon font. Enum `Icon` and helper
  `icon()` in `web/Icons.kt`.
- Decorative only: always next to a text, `aria-hidden`, color of the text. No icon-only buttons.
- Line icons in the navigation and on buttons (`linkButton`, `postButton` and `submit` take `icon`), filled icons (`_FILLED`)
  only in `notice` and `problems`.
- A button with an icon has its label in `span.label`. `app.js` changes only that span.
- New icon: copy the `d` attribute of `symbols/web/<name>/materialsymbolsrounded/<name>_24px.svg` (or
  `_fill1_24px.svg`) from https://github.com/google/material-design-icons into `Icon`. `IconsTest` checks that it is
  only path data. NOTICE already covers it.

## Logo

- `static/logo.svg` (sidebar, login, README) is animated: two lights run through the K and the arrow, then the "o"
  between them lights up.
- Animated with SMIL (`<animate>`), because the content security policy allows no inline styles.
- `static/favicon.svg` is the still version, also shown instead of the logo with `prefers-reduced-motion`.
