<p align="center">
  <img src="src/main/resources/static/logo.svg" width="96" alt="Kovexy logo">
</p>

<h1 align="center">Kovexy</h1>

<p align="center">
  <b>A simple reverse proxy for your homelab, managed in the browser.</b><br>
  Add a domain, point it at your app, done. HTTPS certificates come from Let's Encrypt on their own.
  Run it as a single JAR.
</p>

<p align="center">
  <a href="https://github.com/nexus421/Kovexy/actions/workflows/build.yml"><img src="https://github.com/nexus421/Kovexy/actions/workflows/build.yml/badge.svg" alt="Build"></a>
  <a href="https://github.com/nexus421/Kovexy/releases"><img src="https://img.shields.io/github/v/release/nexus421/Kovexy?include_prereleases&label=release" alt="Latest release"></a>
  <img src="https://img.shields.io/badge/Java-21%2B-orange" alt="Java 21 or newer">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue" alt="License Apache-2.0"></a>
</p>

<p align="center">
  <img src="docs/images/domains.png" width="900" alt="Domains page of the Kovexy admin UI: every domain with its target and state">
  <br>
  <a href="docs/screenshots.md">More screenshots</a>
</p>

> [!WARNING]
> Kovexy is in a long-term test on a real server and not ready for production yet. Breaking changes to config and
> database are announced in the release notes.

- **Simple.** Does exactly what it should, no frills. Everything is set in the browser and applies at once.
- **Secure.** HTTPS only. Protection against scanners, exploits and AI crawlers is built in, you switch it on per
  domain.
- **Reliable.** A small set of features a homelab really needs. If something fails, Kovexy comes back by itself. The
  goal for 1.0: updates that do not break anything.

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
- Admin UI with status page, statistics as charts with percentiles and top lists, access log, audit log and security
  events. Light and dark mode, English and German.
- Webhooks with a ready preset for [KNot](https://github.com/nexus421/KNot), backup and restore.
- Watchdog through systemd, a broken database is put aside, the proxy starts even when the admin UI cannot.

## Quick start

You need a Linux server with systemd and Java 21 or newer, reachable from the internet on ports 80 and 443. Recommended
is Amazon Corretto 25, see [Deployment](docs/deployment.md#java).

**1. Download** the [latest release](https://github.com/nexus421/Kovexy/releases/latest) and the systemd unit:

```bash
cd "$(mktemp -d)"
curl -fL --remote-name-all https://github.com/nexus421/Kovexy/releases/latest/download/kovexy.jar{,.sha256} \
  https://raw.githubusercontent.com/nexus421/Kovexy/master/deploy/kovexy.service
sha256sum -c kovexy.jar.sha256
```

**2. Install and start it:**

```bash
sudo install -Dm 0644 kovexy.jar /opt/kovexy/kovexy.jar
sudo install -Dm 0644 kovexy.service /etc/systemd/system/kovexy.service
sudo systemctl daemon-reload
sudo systemctl enable --now kovexy
```

The first start writes an admin password to the log:

```bash
journalctl -u kovexy | grep "admin password"
```

**3. Open the admin UI.** It only listens on the server itself, so open an SSH tunnel from your computer and go to
`http://127.0.0.1:8000`. It also works [without a tunnel](docs/deployment.md#without-an-ssh-tunnel).

```bash
ssh -L 8000:127.0.0.1:8000 you@your-server
```

**4. Add a backend and a domain.** The DNS entry of the domain has to point to your server, then Kovexy gets the
certificate.

There is no Docker image yet. If you need one, open an issue.

**Just looking around?** With a clone and JDK 25 this starts Kovexy with two demo backends, the admin UI is on
`http://localhost:18000`:

```bash
./gradlew devRun
```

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

## Scope

Kovexy stays small on purpose, in the code and in daily use. A new feature has to earn its place, because each one
brings settings, pages and things that can break, and in a reverse proxy that faces the internet one more door to
guard. Most requests are therefore declined, good ideas included.

Left out on purpose:

- DNS-01, wildcard certificates, wildcard domains, on-demand TLS or other CAs than Let's Encrypt
- Import of own certificates
- TCP or UDP streams, only HTTP and WebSockets
- Rules per path, load balancing or more than one server per backend
- A captcha, proof of work or a login in front of apps, apps protect themselves
- Large WAF rule sets like the OWASP CRS or a full honeypot
- Container discovery (Incus, Docker labels), it would need root
- A plugin system, an API, MCP or Terraform
- High availability, clustering or Postgres
- AI features

## Why Kovexy

Kovexy is made for what a homelab needs and nothing more. It is built with Kotlin and Ktor to show that readable code
on the JVM makes a clean and reliable reverse proxy. At homelab load it answers as fast as Zoraxy. Read
[the story](docs/story.md) and the [performance numbers](docs/performance.md).

Many ideas come from [Zoraxy](https://github.com/tobychui/zoraxy) (features, admin UI) and
[Caddy](https://caddyserver.com) (protocol details, certificates). Both are mature and a great choice if you need a
reverse proxy that is ready for production today.

Kovexy is written with AI. Code, tests and documentation were created with Claude by Anthropic, directed by me.

## Contributing

Bug reports are always welcome. Report security issues privately, see [SECURITY.md](SECURITY.md). Please open an
issue before you send a pull request for a new feature.

## License

[Apache License 2.0](LICENSE), Copyright 2026 Marvin Kickner. Whoever passes Kovexy on, changed or not, has to keep
the [NOTICE](NOTICE) file with it. The name "Kovexy" is not licensed with the code. Third party patterns, data and
icons are listed in NOTICE with their licenses.
