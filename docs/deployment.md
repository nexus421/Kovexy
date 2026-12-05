# Deployment

Kovexy is a fat JAR with a systemd unit. It needs Java 21 or newer. Recommended is Amazon Corretto in the latest LTS
version, today Corretto 25, installed from Amazon's apt repository so it is updated with the rest of the system. The
OpenJDK 21 that Debian 13 ships works too (`apt install openjdk-21-jre-headless`).

## Java

Corretto 25 on Debian, from Amazon's [installation guide](https://docs.aws.amazon.com/corretto/latest/corretto-25-ug/generic-linux-install.html):

```bash
wget -O - https://apt.corretto.aws/corretto.key | sudo gpg --dearmor -o /usr/share/keyrings/corretto-keyring.gpg && \
echo "deb [signed-by=/usr/share/keyrings/corretto-keyring.gpg] https://apt.corretto.aws stable main" | sudo tee /etc/apt/sources.list.d/corretto.list
```

```bash
sudo apt-get update && sudo apt-get install -y java-25-amazon-corretto-jdk
```

The unit starts `/usr/bin/java`. If `java -version` does not name Corretto afterwards, another Java is the default:

```bash
sudo update-alternatives --config java
```

## Why there is no Docker image

Kovexy ships as one fat JAR with a systemd unit, on purpose. Java is a package of the system and is updated with it,
a container image would need a rebuild for every Java update. And a fat JAR already brings all its dependencies, so
a container adds little unless everything on the host runs in Docker anyway. If you need an official image, open an
issue. If there is demand, it will come.

## Install

```bash
sudo mkdir -p /opt/kovexy
sudo cp kovexy.jar /opt/kovexy/
sudo chmod 0644 /opt/kovexy/kovexy.jar
sudo cp deploy/kovexy.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now kovexy
```

The first start creates an admin password and prints it once:

```bash
journalctl -u kovexy | grep "admin password"
```

`sudo java -jar /opt/kovexy/kovexy.jar dataDir=/var/lib/kovexy reset-password` creates a new one at any time.

## The unit

`deploy/kovexy.service` runs Kovexy as `DynamicUser=yes` with only `CAP_NET_BIND_SERVICE` for ports 80 and 443.
Kovexy needs no root. Until 0.3.0 there was a second unit `kovexy-root.service` for the Incus discovery, it is gone
with the discovery: switch such an installation to `kovexy.service`.

With `DynamicUser` systemd makes the file system read only (`ProtectSystem=strict`). Kovexy only writes to the
`StateDirectory` `/var/lib/kovexy`. That is why `kovexy.json` lives there and not under `/etc`: systemd does not hand
`ConfigurationDirectory` to the service user, and the admin UI must write the file. The unit sets
`LimitNOFILE=1048576` like Caddy's unit, otherwise the default limit of open files caps the number of connections.

## Directories

| Path | Content | Mode |
|---|---|---|
| `/opt/kovexy/kovexy.jar` | Program | `0644` |
| `/var/lib/kovexy/kovexy.json` | Whole configuration | `0600` |
| `/var/lib/kovexy/kovexy.db` | SQLite: access log, statistics, sessions, bans | `0600` |
| `/var/lib/kovexy/certs/` | Certificates, keys, ACME account key | `0700` / `0600` |
| `/var/lib/kovexy/www/` | Fallback | `0755` |
| `/var/lib/kovexy/logs/app.log` | Program log, also in the journal | `0600` |
| `/var/lib/kovexy/backups/` | Copies before every save, restore points | `0700` |

## Reaching the admin UI with TLS

The admin UI listens on `127.0.0.1:8000`. To reach it under a domain with a certificate, like Zoraxy:

1. Add a backend `kovexy-admin` with the address `127.0.0.1:8000`.
2. Add a domain `proxy.example.com` with the route `/` to that backend.
3. Set Settings, Public URL to `https://proxy.example.com`.

### Without an SSH tunnel

The first setup needs neither the admin UI nor a tunnel. Write the same three entries into `kovexy.json` by hand,
Kovexy picks up the file while running (see [configuration.md](configuration.md) "The config file"):

1. Open the file with an editor that writes it in place, for example `sudo nano /var/lib/kovexy/kovexy.json`. A tool
   that replaces the file (`sed -i`, a copy over it) leaves it owned by root, and the service user can no longer read
   it.
2. Add the backend, the domain and the public URL. Keep what is already there, under `admin` only `publicUrl` is new:

```json
"admin": {
  "publicUrl": "https://proxy.example.com"
},
"backends": [
  {
    "name": "kovexy-admin",
    "address": "127.0.0.1:8000"
  }
],
"domains": [
  {
    "names": [
      "proxy.example.com"
    ],
    "routes": [
      {
        "path": "/",
        "target": {
          "type": "backend",
          "backend": "kovexy-admin"
        }
      }
    ]
  }
]
```

3. Check the file. A file Kovexy rejects changes nothing, the running config stays and the reason is in the journal:

```bash
sudo java -jar /opt/kovexy/kovexy.jar dataDir=/var/lib/kovexy check
```

4. Wait for the certificate. The journal shows `Certificate for proxy.example.com issued` or, with the reason,
   `Certificate for proxy.example.com failed`:

```bash
journalctl -u kovexy -f
```

Then open `https://proxy.example.com` and log in with the password from the journal. Until a domain is set up, every
HTTPS request gets the self-signed fallback certificate (`kovexy-fallback`) and a page saying that no domain is set up,
so a browser warning at that point means the route is missing, not that the firewall blocks. Without an access profile
the admin UI is open to the whole internet with only its login in front. Add an allow list or switch to OIDC soon.

Requests then reach the admin UI from `127.0.0.1`. Kovexy's proxy hands the real visitor address (after
`trustedProxies`) to the admin UI in a header signed with a secret of the running process, so login lockouts and logs
see the real address. `X-Forwarded-For` is never believed by the admin UI, any local process could set it. Restrict that domain with an access profile, e.g. an allow list for
your home network.

That domain belongs to the admin UI alone. A domain with a route to the admin UI may also have redirects and deny
routes, but no route to another backend and no static files: an app or a page on the same origin could call the
admin UI with your login. The configuration check refuses such a domain (since 30.11.2026). A backend counts as the admin UI when
its address uses the admin port on `127.0.0.1`, `::1`, `localhost` or the admin address. Reached through the
LAN address of the own host instead, Kovexy does not recognize it, so use loopback as above.

## Ports

Ports 80 and 443 must be reachable from the internet for every domain that should get a certificate. If one of them
cannot be bound at start, Kovexy ends with exit code 78 and systemd tries again with a growing delay (see "Coming back
by itself"). An admin address that cannot be bound does not stop the proxy, see below.

## Outgoing connections

Kovexy only connects to the outside for:

- the ACME CA (Let's Encrypt by default),
- `api.github.com` for the update check (can be turned off),
- `github.com` for the country data, once a week (the statistics use it too),
- the OIDC provider, when OIDC is set up,
- webhook targets.

## Memory

The unit is sized for a host from 2 cores and 2 GB of memory: at most 512 MB of heap (`-Xmx512m`) with the G1
collector (until 05.12.2026 it was `-Xmx1g`). `G1PeriodicGCInterval` and the two `HeapFreeRatio` flags hand memory
that is no longer needed back to the system, so the process stays small while there is little traffic. In a test 10000 idle TLS connections (the default
of `limits.maxConnections`) needed about 90 MB of heap, the loaded country data (595025 ranges) about 22 MB (both
measured on 18.11.2026).

The JVM uses the heap it may use to collect garbage less often, so `-Xmx` is a limit, not the need. Measured on
05.12.2026 with Kovexy pinned to 2 cores, 20 seconds each of 50 and 500 connections with 1 KiB answers and 4 parallel
downloads of 100 MB (Java 25, a desktop machine):

| `-Xmx` | Peak RSS | RSS 60 s after the load |
|---|---|---|
| `1g` | 761 MB | 754 MB |
| `512m` | 591 MB | 552 MB |
| `384m` | 527 MB | 405 MB |

The throughput was about the same in all three. The heap that was really in use after a full collection was about
50 MB in each run, no run ran out of memory. A
larger heap only keeps more garbage between collections, 512 MB leaves room for rare peaks such as large WebSocket
messages.

On a small host (1 core, 1 GB of memory) use the serial collector and a smaller heap in `ExecStart`:

```
/usr/bin/java -Xmx384m -XX:+UseSerialGC -XX:MinHeapFreeRatio=10 -XX:MaxHeapFreeRatio=30 -XX:+ExitOnOutOfMemoryError --enable-native-access=ALL-UNNAMED -jar /opt/kovexy/kovexy.jar dataDir=/var/lib/kovexy
```

`-XX:+ExitOnOutOfMemoryError` ends Kovexy when the heap runs full, systemd starts it again (see below).

## Coming back by itself

A reverse proxy that stays down takes every service behind it along, so Kovexy and its unit are built to come back on
their own (decided on 29.11.2026). After changing a unit run `sudo systemctl daemon-reload`.

- **Every end is restarted** (`Restart=always`), except `systemctl stop`. That includes exit code 78 (rejected config,
  proxy port taken): once the cause is gone, Kovexy comes back without anybody restarting it. The delay starts at 2
  seconds and grows in 10 steps to 2 minutes (`RestartSec`, `RestartSteps`, `RestartMaxDelaySec`, systemd 254 or
  newer, Debian 13 has 257). `StartLimitIntervalSec=0` keeps systemd from ever giving up.
- **Watchdog** (`WatchdogSec=30s`): every 10 seconds Kovexy asks itself over a probe port on `127.0.0.1` (picked by the
  operating system, it answers `ok` and nothing else) and only then reports to systemd through `systemd-notify`
  (`NotifyAccess=all`). A Kovexy that hangs, runs out of threads or is stuck in garbage collection stops reporting,
  after 30 seconds systemd kills it with `SIGKILL` (`WatchdogSignal`) and starts it again. The probe port has no
  connection limits, a flood on the proxy ports does not look like a hang. The journal shows `Watchdog timeout`.
- **Admin address taken or missing** (for example a VPN address that is not up yet at boot): the proxy starts anyway,
  the admin UI is tried again every 30 seconds. The log gets an error once and an info line when it opens, the
  webhook events `adminUnavailable` and `adminAvailable` report both.
- **Broken database:** if SQLite reports `kovexy.db` as broken or as no database at all when Kovexy starts, the file
  (with its `-wal` and `-shm` files) is moved to `kovexy.db.broken-<time>` and a new database is created. Statistics,
  logs, sessions and bans start empty.
  `kovexy.json` and the certificates are not affected. The log gets an error, the webhook event `databaseReplaced`
  reports it. Other errors (for example missing rights) are not treated like this, they end Kovexy as before.
- **Broken `kovexy.json`:** there is no fall back to an older copy, an older config could open what was closed on
  purpose. A file edited by hand that Kovexy rejects keeps the running config, every admin page shows a warning that
  Kovexy would not start with it. If Kovexy is started with it, it ends with 78 and comes back as soon as the file is
  fixed. Check a file edited by hand with:

```bash
sudo java -jar /opt/kovexy/kovexy.jar dataDir=/var/lib/kovexy check
```

## OIDC with Pocket ID

1. Create an OIDC client in Pocket ID with the callback URL `https://proxy.example.com/auth/callback` and restrict it
   to a user group ("Selected user groups").
2. In Kovexy under Settings set the public URL, then issuer, client ID and client secret, and choose the login mode.
3. Keep a shell on the server at hand: `java -jar /opt/kovexy/kovexy.jar dataDir=/var/lib/kovexy login-mode=password`
   switches back if the provider is down.

## Updates

The admin UI shows a newer release in the footer (at most one question to GitHub per hour, only while somebody uses
the UI, nothing is downloaded). Replace the JAR and run `sudo systemctl restart kovexy`.
