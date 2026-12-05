<p align="center">
  <img src="src/main/resources/static/logo.svg" width="96" alt="Kovexy logo">
</p>

<h1 align="center">Kovexy</h1>

<p align="center">
  <b>The reverse proxy for your homelab that you run from the browser.</b><br>
  Domains, backends, certificates and protection in one web UI. Every change applies at once, without a restart.
</p>

<p align="center">
  <a href="https://github.com/nexus421/Kovexy/actions/workflows/build.yml"><img src="https://github.com/nexus421/Kovexy/actions/workflows/build.yml/badge.svg" alt="Build"></a>
  <a href="https://github.com/nexus421/Kovexy/releases"><img src="https://img.shields.io/github/v/release/nexus421/Kovexy?include_prereleases&label=release" alt="Latest release"></a>
  <img src="https://img.shields.io/badge/Java-21%2B-orange" alt="Java 21 or newer">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue" alt="License Apache-2.0"></a>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: light)" srcset="docs/images/statistics-light.png">
    <img src="docs/images/statistics-dark.png" width="900" alt="Statistics page of the Kovexy admin UI with requests, answers by status class, blocked requests and response time percentiles">
  </picture>
</p>

> [!WARNING]
> Kovexy is a proof of concept and not ready for production yet. See [Status](#status).

## Why Kovexy

- **Click instead of config files.** Add a domain, point it at a backend, done. Kovexy fetches the certificate from
  Let's Encrypt and serves it. The config is still one readable JSON file if you prefer an editor.
- **Never restarts.** Routes, certificates, access rules and limits change live, the proxy keeps serving.
- **HTTPS or nothing.** Port 80 only answers ACME challenges and redirects everything else.
- **Protection built in.** Scanners that touch a trap path like `/.env` are banned for all your domains. Exploit
  filter, AI crawler block, country rules, rate limit and reCAPTCHA come with it, no plugins.
- **You see what happens.** Statistics with percentiles and top lists, a searchable access log, security events and
  an audit log of every change.
- **One file, no Docker.** A single JAR next to a systemd unit. SQLite is inside. If something breaks, Kovexy comes
  back by itself.
- **Kotlin and the JVM, on purpose.** Built with Kotlin and Ktor to show that readable code makes a clean and
  reliable reverse proxy. At homelab load it answers as fast as Zoraxy. Read [the story](docs/story.md) and the
  [performance numbers](docs/performance.md).

## Screenshots

| | |
|---|---|
| ![Domains with their routes](docs/images/domains.png) | ![Backends with their health state](docs/images/backends.png) |
| **Domains.** Routes by path to backends, static files, redirects or a block. | **Backends.** One address each, with active and passive health checks. |
| ![Access profile with exploit filter, trap paths and rate limit](docs/images/access.png) | ![Access log with status, duration and backend](docs/images/access-log.png) |
| **Access profiles.** Block and allow lists, exploit filter, trap paths, rate limit. | **Access log.** Every request with status, duration and the backend that answered. |

Light mode, phone width and German are included.

## Features

**Routing**
- Routing by domain and path. The most specific route wins, a prefix only matches at path boundaries.
- Backends with active and passive health checks.
- Static files, redirects, blocked paths and a fallback for unknown domains.
- Request and response headers per route, with a template for security headers.
- HTTP/2, WebSockets, streaming of large bodies in both directions.

**Certificates**
- One certificate per domain from Let's Encrypt (ACME, HTTP-01), renewed automatically and swapped without restart.

**Protection**
- Access profiles per domain or route: IP and country rules, exploit filter, AI crawlers, trap paths with automatic
  bans, rate limit, allowed methods, Google reCAPTCHA, Basic Auth.
- DynDNS: routers report their changing IP and Kovexy adds it to the allow list of chosen access profiles. One login
  per device, never share it between devices.
- Admin login with password, OIDC or both.

**Operations**
- Admin UI with live status, statistics as charts with percentiles and top lists, access log, audit log and security
  events. Light and dark mode, English and German.
- Webhooks with a ready preset for [KNot](https://github.com/nexus421/KNot), backup and restore.
- Watchdog through systemd, a broken database is put aside, the proxy starts even when the admin UI cannot.

## Kovexy, Zoraxy and Caddy

Kovexy takes its ideas from [Zoraxy](https://github.com/tobychui/zoraxy) (features, admin UI) and
[Caddy](https://caddyserver.com) (protocol details, certificates). Both are mature projects. How they differ:

| | Kovexy | Zoraxy | Caddy |
|---|---|---|---|
| Configured through | Web UI or `kovexy.json` | Web UI | Caddyfile or JSON API |
| Runs as | One JAR with Java 21 | Single binary or Docker | Single binary or Docker |
| Certificates | Let's Encrypt, HTTP-01 | Let's Encrypt, HTTP-01 and DNS-01 | Automatic HTTPS, DNS-01 through plugins |
| Country rules | Built in | Built in | Through plugins |
| TCP and UDP streams | No | Yes | Through a plugin |
| License | Apache-2.0 | AGPL-3.0 | Apache-2.0 |
| Maturity | Proof of concept | In use for years | In use for years, widely deployed |

Choose Kovexy if you want one small web UI for a handful of homelab services with protection and statistics
included. Choose Caddy if you prefer config as code or need HTTP/3 and wildcard certificates. Choose Zoraxy if you
want a web UI with stream proxying. Choose either of them if you need a tool that is ready for production today.

## Status

All three phases are implemented: core, protection, and captcha and extended statistics. The Incus discovery of
phase 3 was removed again after 0.3.0-test, it was the only part that needed root. Not yet run in real operation. As
long as only a password protects the admin UI, every page says so.

## Quick start

Needs Java 21 or newer. Download `kovexy.jar` from the [releases](https://github.com/nexus421/Kovexy/releases).

```bash
sudo mkdir -p /opt/kovexy
sudo cp kovexy.jar /opt/kovexy/
sudo cp deploy/kovexy.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now kovexy
journalctl -u kovexy | grep "admin password"
```

Open the admin UI on the server at `http://127.0.0.1:8000` (for example through an SSH tunnel) and log in with the
password from the log. Then add a backend and a domain. Without a tunnel, put the admin domain into `kovexy.json` by
hand first, see [Deployment](docs/deployment.md#without-an-ssh-tunnel).

## Documentation

- [Usage](docs/usage.md): the admin UI and how requests are handled
- [Configuration](docs/configuration.md): command line, `kovexy.json`, every field
- [Deployment](docs/deployment.md): systemd, directories, reaching the admin UI with TLS
- [Security](docs/security.md): what Kovexy protects and how
- [Development](docs/development.md): build, tests, project layout
- [Performance](docs/performance.md): how fast Kovexy is, what the JVM can do and why it keeps Ktor
- [The story](docs/story.md): why Kovexy exists

Kovexy is written with AI. Code, tests and documentation were created with Claude by Anthropic, directed by me.

## License

[Apache-2.0](LICENSE)
