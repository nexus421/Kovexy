<p align="center">
  <img src="src/main/resources/static/logo.svg" width="96" alt="Kovexy logo">
</p>

<h1 align="center">Kovexy</h1>

<p align="center">
  <b>The reverse proxy for your homelab that you run from the browser.</b><br>
  Domains, backends, certificates and protection in one web UI.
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
    <img src="docs/images/statistics-dark.png" width="900" alt="Statistics page of the Kovexy admin UI with requests per domain by status class, blocked requests, server errors and the median response time">
  </picture>
  <br>
  <a href="docs/screenshots.md">More screenshots</a>
</p>

> [!WARNING]
> Kovexy is in testing and not ready for production yet, see [Status](#status). Breaking changes to config
> and database are announced in the release notes.

## Why Kovexy

- **Click instead of config files.** Add a domain, point it at a backend, done. Kovexy fetches the certificate from
  Let's Encrypt and serves it. The config is still one readable JSON file if you prefer an editor.
- **HTTPS or nothing.** Port 80 only answers ACME challenges and redirects everything else.
- **Protection built in.** Scanners that touch a trap path like `/.env` are banned for all your domains. Exploit
  filter, AI crawler block, country rules, rate limit and Basic Auth come with it, no plugins.
- **You see what happens.** Statistics with percentiles and top lists, a searchable access log, security events and
  an audit log of every change.
- **One file, no Docker.** A single JAR next to a systemd unit. SQLite is inside. If something breaks, Kovexy comes
  back by itself. [Docker](docs/deployment.md#docker).
- **Kotlin and the JVM, on purpose.** Built with Kotlin and Ktor to show that readable code makes a clean and
  reliable reverse proxy. At homelab load it answers as fast as Zoraxy. Read [the story](docs/story.md) and the
  [performance numbers](docs/performance.md).

## Features

**Routing**
- One target per domain: a backend, static files or a redirect. The path reaches it unchanged.
- Backends with active and passive health checks.
- A fallback for unknown domains.
- Request and response headers per domain, with a template for security headers.
- HTTP/2, WebSockets, streaming of large bodies in both directions.

**Certificates**
- One certificate per domain from Let's Encrypt (ACME, HTTP-01), renewed automatically and swapped without restart.

**Protection**
- Access profiles per domain: IP and country rules, exploit filter, AI crawlers, trap paths with automatic
  bans, rate limit, allowed methods, Basic Auth.
- DynDNS: routers report their changing IP and Kovexy adds it to the allow list of chosen access profiles. One login
  per device, never share it between devices. If you like, Kovexy then sends a request of your choice, for example to
  update a DNS record at your provider.
- Admin login with password, OIDC or both.

**Operations**
- Admin UI with live status, statistics as charts with percentiles and top lists, access log, audit log and security
  events. Light and dark mode, English and German.
- Webhooks with a ready preset for [KNot](https://github.com/nexus421/KNot), backup and restore.
- Watchdog through systemd, a broken database is put aside, the proxy starts even when the admin UI cannot.

## Scope

Kovexy follows KISS and should stay small, in the code and in daily use: as little configuration as possible, as
much as needed. Every feature brings new settings, new pages and new things that can break, and in a reverse proxy
that faces the internet every one of them is one more door to guard. So new features are not ruled out, but most
requests will be declined, good ideas included.

Kovexy will not get:

- DNS-01, wildcard certificates, wildcard domains, on-demand TLS or other CAs than Let's Encrypt
- Import of own certificates
- TCP or UDP streams, only HTTP and WebSockets
- Rules per path, load balancing or more than one server per backend
- A captcha, proof of work or a login in front of apps, apps protect themselves
- Large WAF rule sets like the OWASP CRS or a full honeypot
- Container discovery (Incus, Docker labels)
- A plugin system, an API, MCP or Terraform
- High availability, clustering or Postgres
- AI features

If you need any of this, Caddy or Zoraxy are a better fit.

## Inspiration

Kovexy takes many of its ideas from [Zoraxy](https://github.com/tobychui/zoraxy) (features, admin UI) and
[Caddy](https://caddyserver.com) (protocol details, certificates). Both are mature projects in use for years and a
great choice if you need a reverse proxy that is ready for production today.

## Status

All three phases are implemented: core, protection and extended statistics. The Incus discovery of phase 3 was
removed again after 0.3.0-test, it was the only part that needed root. Runs on a test server, not yet in front of
production services. As long as only a password protects the admin UI, every page says so.

## Quick start

Needs Java 21 or newer, recommended is Amazon Corretto 25 (see [Deployment](docs/deployment.md#java)). No clone needed, this gets `kovexy.jar` of the [latest release](https://github.com/nexus421/Kovexy/releases/latest) with its SHA-256 sum and the systemd unit:

```bash
cd "$(mktemp -d)"
curl -fL --remote-name-all https://github.com/nexus421/Kovexy/releases/latest/download/kovexy.jar{,.sha256} \
  https://raw.githubusercontent.com/nexus421/Kovexy/master/deploy/kovexy.service
sha256sum -c kovexy.jar.sha256
```

```bash
sudo install -Dm 0644 kovexy.jar /opt/kovexy/kovexy.jar
sudo install -Dm 0644 kovexy.service /etc/systemd/system/kovexy.service
sudo systemctl daemon-reload
sudo systemctl enable --now kovexy
journalctl -u kovexy | grep "admin password"
```

Open the admin UI on the server at `http://127.0.0.1:8000` (for example through an SSH tunnel) and log in with the
password from the log. Then add a backend and a domain. Without a tunnel, put the admin domain into `kovexy.json` by
hand first, see [Deployment](docs/deployment.md#without-an-ssh-tunnel).

## Documentation

- [Screenshots](docs/screenshots.md): the main pages of the admin UI
- [Usage](docs/usage.md): the admin UI and how requests are handled
- [Configuration](docs/configuration.md): command line, `kovexy.json`, every field
- [Deployment](docs/deployment.md): systemd, directories, reaching the admin UI with TLS
- [Security](docs/security.md): what Kovexy protects and how
- [Decisions](docs/decisions.md): what reviews found and Kovexy leaves as it is on purpose
- [Development](docs/development.md): build, tests, project layout
- [Performance](docs/performance.md): how fast Kovexy is, what the JVM can do and why it keeps Ktor
- [The story](docs/story.md): why Kovexy exists

Kovexy is written with AI. Code, tests and documentation were created with Claude by Anthropic, directed by me.

## Contributing

Bug reports are always welcome. Report security issues privately, see [SECURITY.md](SECURITY.md). Please open an
issue before you send a pull request for a new feature.

## License

[Apache License 2.0](LICENSE), Copyright 2026 Marvin Kickner. Whoever passes Kovexy on, changed or not, has to keep
the [NOTICE](NOTICE) file with it. The name "Kovexy" is not licensed with the code. Third party patterns, data and
icons are listed in NOTICE with their licenses.
