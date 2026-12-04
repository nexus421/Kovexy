# Development

Kotlin 2.4.21 on the JVM, Gradle wrapper, toolchain Amazon Corretto 25 with bytecode 21. Code, KDoc and docs are
English, the German concept lives outside the repository.

## Build and test

```bash
./gradlew build shadowJar
```

The fat JAR is `build/libs/kovexy.jar`.

The tests use real ports: a small Ktor CIO server plays the backend, requests go over plain sockets and TLS with
SNI. Covered: certificate per domain and fallback, certificate swaps under load without errors, admin port moved
while running, HTTP/2 (needs `curl`), WebSocket through an idle timeout and closing after a config change, 50 MB
download and 20 MB upload streamed, an invalid file changing nothing, routing, headers, redirects, static files,
fallback, health checks, admin UI guards and forms, backup, renewal backoff,
webhook bundling. Phase 2: IP lists, route profile replacing the domain profile, trap paths banning for all domains
with lift and expiry, exploit filter, AI crawlers, rate limit, methods, Basic Auth, connection limit changed while
running (with TLS), OIDC login in the modes `oidc` and `both` against a mock provider, audit diff without secrets,
country data refused on a wrong checksum. Phase 3: reCAPTCHA end to end against a fake Google endpoint (v2 and v3, wrong
answer, scope per profile and domain, cookie not forwarded), no captcha way past the exploit filter, the rate limit on
`/.kovexy/`, forged identity headers dropped, no login paths of Kovexy on a domain, top lists with the space saving limit,
percentiles, retention of top IPs, IPv6 peers without brackets. After the Phase 2 decisions: expired certificates of
unused domains removed, Basic Auth passwords of any length with hint, AI crawler list changed live, the own address marked, the frequent user agents, links from blocked kinds to security events.

### ACME with Pebble

`PebbleAcmeTest` issues a real certificate through HTTP-01 against [Pebble](https://github.com/letsencrypt/pebble),
never against Let's Encrypt. Without Pebble it is skipped. CI installs it
(`go install ...pebble/v2/cmd/pebble@<version>`,
pinned in `.github/workflows/build.yml`) and maps `kovexy.localhost` to 127.0.0.1 in `/etc/hosts`. Take care that
`pebble` is the ACME test server and not Canonical's service manager of the same name.

```bash
KOVEXY_PEBBLE=/path/to/pebble ./gradlew test --tests '*PebbleAcmeTest*'
```

The test domain must resolve to 127.0.0.1 for Pebble, by default `kovexy.localhost`, set `KOVEXY_PEBBLE_DOMAIN` for
another one.

### Fuzz tests

`fuzz/ParserFuzzTest` fuzzes the parsers on the proxy path with [Jazzer](https://github.com/CodeIntelligenceTesting/jazzer):
path normalization and prefix stripping, path encoding, IP literals, CIDR ranges, the `Host` header, `X-Forwarded-For`,
the config parser, Basic Auth decoding and text cleaning. Each test checks that nothing throws and that an invariant
holds, for example that a normalized path has no `..` segment.

A normal `./gradlew test` runs them in regression mode, only with the inputs under
`src/test/resources/bayern/kickner/kovexy/fuzz/ParserFuzzTestInputs/<method>`, in a few seconds. Real fuzzing runs one
test at a time, two minutes each (`maxDuration`):

```bash
JAZZER_FUZZ=1 ./gradlew test --rerun --tests 'bayern.kickner.kovexy.fuzz.ParserFuzzTest.normalizedPath'
```

A finding is written as input file into that directory and stays part of the regression run once committed.
`src/test/resources/junit-platform.properties` sets the packages Jazzer instruments for coverage explicitly to all of
`bayern.kickner.kovexy`. The config parser gets random text, so it mostly tests JSON errors, not deep config
validation.

In CI the workflow `fuzz.yml` fuzzes every test for two minutes, all in parallel: on every push to `master` and by hand
from the Actions tab. A finding fails its job and is uploaded as artifact `fuzz-finding-<test>`, put the file into the
directory above and commit it.

## Run locally

```bash
./gradlew devRun
```

Proxy on 18080 (plain) and 18443 (TLS), admin UI on `http://localhost:18000` with the login mode `oidc` against the
mock OIDC provider from the test sources on port 18001 (pick a user, no password), two demo backends behind
`http://app.localhost:18080` with the access profile `demo-protection`. The password `kovexy dev password only` is set
as well, for switching the login mode. Data in `build/dev`, delete it to start over. ACME uses Let's
Encrypt staging there and fails, because nobody can reach the machine, that is expected.

## Release

Bring `develop` to `master` and wait until the workflow `Fuzz` passed (about five minutes, see "Fuzz tests"). Then
publish a release on GitHub with the tag `v<version>` from `build.gradle.kts`. The workflow checks the tag, runs the
tests, builds `kovexy.jar` and attaches it with its SHA-256 sum.

## CI permissions

Both workflows build with `contents: read`, so no Gradle plugin, dependency or test gets a token that can push. Write
access has only a small job after a passed build: in `build.yml` the dependency graph for Dependabot (pushes to
`master` only, through `gradle/actions/dependency-submission`), in `release.yml` the job that attaches the JAR it
gets as an artifact from the build job. Actions are pinned by commit SHA. The Gradle wrapper checks the distribution
against `distributionSha256Sum`. After a Gradle update take the sum from
`https://services.gradle.org/distributions/gradle-<version>-bin.zip.sha256`, `./gradlew wrapper --gradle-version <version>
--gradle-distribution-sha256-sum <sum>` writes both. Every dependency and plugin is checked against its SHA-256 sum
in `gradle/verification-metadata.xml`, see "Updating dependencies".

## Fat JAR check

```bash
unzip -p build/libs/kovexy.jar META-INF/services/org.slf4j.spi.SLF4JServiceProvider
```

must print `bayern.kickner.klogger.slf4j.KloggerServiceProvider`, Jetty logs through SLF4J.

## Updating dependencies

Versions are pinned in `gradle.lockfile`, the SHA-256 sum of every file Gradle downloads (dependencies, plugins,
their POM and module files) in `gradle/verification-metadata.xml`. A file whose sum is missing or different stops the
build with "Dependency verification failed", so a changed file on Maven Central, the Gradle Plugin Portal or
`maven.kickner.bayern` never reaches the JAR. After changing a version in `build.gradle.kts` (a dependency, a plugin
or the BouncyCastle BOM), one command writes both files:

```bash
./gradlew --refresh-dependencies --write-verification-metadata sha256 --write-locks dependencies
```

`--refresh-dependencies` is needed: with a warm cache Gradle does not read the BOM and parent POM files of the plugins
again and leaves them out, the build then passes locally but fails on a fresh cache like in CI (happened on
01.12.2026 with 17 such files). Then run the build and commit both files. Gradle only adds entries, sums of versions no longer used stay in the file
and do no harm. After a larger update they can be cleared by deleting the `<components>` entries and running the
command again.

Three kinds of files are trusted without a sum (`<trusted-artifacts>` in the same file): `-sources.jar` and
`-javadoc.jar`, which only the IDE downloads and which never reach the build, and
`org.gradle:github-dependency-graph-gradle-plugin`, which `gradle/actions/dependency-submission` loads in the
`dependency-graph` job of `build.yml`. Its version comes from the action, which is pinned by commit SHA, so a sum
here would only break that job on every update of the action.

If the build fails with "Dependency verification failed" without a version change, open the report Gradle links. A
file with a **different** sum: do not regenerate, compare it with the checksum file the repository publishes next to
the file (`.sha256`, at least `.sha1`) and find out why it changed. A file with **no** sum yet (usually a BOM or
parent POM that a warm cache skipped): run the update command above, then compare each new sum with the file
downloaded directly from Maven Central before committing.

htmx and its SSE extension are vendored under `src/main/resources/static/vendor/htmx`. Update them from the npm
tarballs, check the `integrity` value of the registry and update `SHA256SUMS`.

## Project layout

| Package | Content |
|---|---|
| `bayern.kickner.kovexy` | `Main.kt` (command line), `Kovexy.kt` (wiring, live apply), `Common.kt`, `UpdateCheck.kt`, `Watchdog.kt` (systemd watchdog) |
| `config` | Data model, validation, `ConfigStore` (atomic writes, backups, file watcher), network helpers |
| `tls` | `DynamicKeyManager`, `CertStore`, `CertificateManager` (renewal, backoff), acme4j issuer |
| `proxy` | Jetty server and connectors, routing table, `ProxyHandler`, backend state, health checks, WebSocket relay, headers |
| `site` | Static files, neutral pages |
| `web` | Admin UI: guards, layout, pages, SVG charts |
| `auth` | Password hashing, sessions, login lockout |
| `stats` | SQLite through Exposed, access log and statistics writer |
| `notify` | Events and webhooks |
| `access` | Access profiles: country data, exploit patterns, rate limit, bans, Basic Auth, captcha |
| `dyndns` | DynDNS: address rules, state file of reported addresses and merged allow lists, the `/nic/update` endpoint |
| `host` | The host itself: listening sockets from `/proc/net/tcp` and `tcp6`, probe of one port |
| `audit` | Audit log, security events, config diff |
| `backup` | Backup and restore |

## Endpoints of the admin UI

| Path | Purpose |
|---|---|
| `GET /login`, `POST /login`, `POST /logout` | Login |
| `GET /auth/start`, `GET /auth/callback` | OIDC login of the admin, public |
| `/access`, `/access/{name}` | Access profiles |
| `/dyndns`, `/dyndns/{name}`, `POST /dyndns/{name}/password`, `POST /dyndns/{name}/delete` | DynDNS clients |
| `/security`, `POST /security/lift` | Bans and security events |
| `/audit` | Audit log |
| `GET /`, `GET /status/events` | Status page and its SSE stream |
| `/domains`, `/domains/{i}`, `/domains/{i}/routes/{j}` | Domains and routes |
| `/backends`, `/backends/{name}`, `POST /backends/new/take` | Backends, taking a listening port into the form for a new one |
| `/fallback` | Fallback |
| `/certificates`, `POST /certificates/acme`, `POST /certificates/renew` | Certificates |
| `/statistics`, `/statistics/chart.svg` | Statistics and charts |
| `/access-log` | Access log |
| `/webhooks`, `/webhooks/{name}`, `POST /webhooks/{name}/test` | Webhooks |
| `/settings`, `POST /settings/login`, `POST /settings/app-login`, `POST /settings/password`, `POST /settings/backup`, `POST /settings/restore` | Settings |
| `GET /healthz`, `/static/*` | Public |

On every proxied domain Kovexy owns `/.kovexy/`: `captcha.js`, `POST captcha/verify`, `auth/start`, `auth/callback`,
`auth/logout`.

## Verification status

| What | How |
|---|---|
| Proxy, TLS, WebSocket, HTTP/2, live changes, admin UI | Integration tests with real ports |
| ACME issuance | `PebbleAcmeTest`, only with Pebble installed |
| UI at desktop and phone width, light and dark | Checked in the browser with `devRun` |
| 10000 idle TLS connections, connection limit at 10000 | Load test against `devRun` on 18.11.2026: about 90 MB heap, the 10001st connection is closed |
| Download of the real country data | Checked with `devRun` on 18.11.2026 |
| Phase 3 pages at desktop and phone width | Checked in the browser with `devRun` on 18.11.2026 |
| Real reCAPTCHA | Not tested |
| Real Let's Encrypt, real OIDC provider, long running operation, throughput | Not tested |

## Languages of the admin UI

English is built in. Every text the admin UI shows goes through `t("English text")` (`i18n/I18n.kt`) or through a layout
helper that does it (`pageHeader`, `card`, `fold`, `pill`, the field helpers, `helpButton`). A text with values uses
`{0}`, `{1}` and so on: `t("{0} entries", count)`. Another language is a dictionary `src/main/resources/i18n/<code>.json`
(English text to the text in that language) and one more entry in `LANGUAGES`. A text without an entry shows in English.
The key is the English text itself, so changing an English sentence needs the same change in the dictionaries.

Logs, error messages of the configuration check, webhook texts, the docs and everything visitors see stay English. Put no
`t(...)` around them.

`TranslationsTest` renders every page in German and fails for a text without a translation, for a `t(...)` in the code
that is missing in the dictionary and for a translation that loses a placeholder. To start the dictionary of a new language, run it
with `KOVEXY_COLLECT_TEXTS=/tmp/texts.txt` and it writes the missing texts to that file.
