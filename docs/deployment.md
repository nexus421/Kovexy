# Deployment

Kovexy is one fat JAR with a systemd unit.

- Needs Java 21 or newer.
- Recommended: Amazon Corretto in the latest LTS, today Corretto 25, from Amazon's apt repository. It is then updated
  with the rest of the system.
- The OpenJDK 21 of Debian 13 works too: `apt install openjdk-21-jre-headless`.

## Java

Corretto 25 on Debian, from Amazon's [installation guide](https://docs.aws.amazon.com/corretto/latest/corretto-25-ug/generic-linux-install.html):

```bash
wget -O - https://apt.corretto.aws/corretto.key | sudo gpg --dearmor -o /usr/share/keyrings/corretto-keyring.gpg && \
echo "deb [signed-by=/usr/share/keyrings/corretto-keyring.gpg] https://apt.corretto.aws stable main" | sudo tee /etc/apt/sources.list.d/corretto.list
```

```bash
sudo apt-get update && sudo apt-get install -y java-25-amazon-corretto-jdk
```

The unit starts `/usr/bin/java`. If `java -version` does not name Corretto, pick it as default:

```bash
sudo update-alternatives --config java
```

## Why there is no Docker image

Kovexy ships as one fat JAR with a systemd unit, on purpose.

- Java is a package of the system and is updated with it. An image would need a rebuild for every Java update.
- A fat JAR already brings all its dependencies. A container adds little unless everything on the host runs in
  Docker anyway.

If you need an official image, open an issue. If there is demand, it will come.

## Install

A server needs no clone. `master` is always the latest release, so this gets `kovexy.jar` with its SHA-256 sum and
the unit of the same version:

```bash
cd "$(mktemp -d)"
curl -fL --remote-name-all https://github.com/nexus421/Kovexy/releases/latest/download/kovexy.jar{,.sha256} \
  https://raw.githubusercontent.com/nexus421/Kovexy/master/deploy/kovexy.service
sha256sum -c kovexy.jar.sha256
```

For a fixed version replace `latest/download` with `download/v0.6.0-test` and `master` with `v0.6.0-test`. Then
install and start:

```bash
sudo install -Dm 0644 kovexy.jar /opt/kovexy/kovexy.jar
sudo install -Dm 0644 kovexy.service /etc/systemd/system/kovexy.service
sudo systemctl daemon-reload
sudo systemctl enable --now kovexy
```

The first start prints an admin password once:

```bash
journalctl -u kovexy | grep "admin password"
```

A new one at any time:

```bash
sudo java -jar /opt/kovexy/kovexy.jar dataDir=/var/lib/kovexy reset-password
```

## The unit

- Runs as `DynamicUser=yes`. Kovexy needs no root.
- Only right it gets: `CAP_NET_BIND_SERVICE` for ports 80 and 443.
- The file system is read only (`ProtectSystem=strict`). Kovexy writes only to `/var/lib/kovexy`. That is why
  `kovexy.json` lives there and not under `/etc`: the admin UI must be able to write it.
- Further sandboxing: no devices, kernel settings, kernel modules, clock, namespaces or other processes, only IPv4,
  IPv6 and Unix sockets and the usual system calls of a service (`systemd-analyze security kovexy`: 1.8). Not set
  on purpose: `MemoryDenyWriteExecute` (the JIT needs it), `ProcSubset=pid` (the list of listening ports reads
  `/proc/net/tcp`).
- `LimitNOFILE=1048576` like Caddy, otherwise the limit of open files caps the number of connections.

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

The admin UI listens on `127.0.0.1:8000`. To reach it under a domain with a certificate:

1. Add a backend `kovexy-admin` with the address `127.0.0.1:8000`.
2. Add a domain `proxy.example.com` with that backend as target.
3. Under Settings set the public URL to `https://proxy.example.com`.

Then:

- **Protect that domain.** Without an access profile the admin UI is open to the internet with only its login in
  front. Add an allow list for your home network or switch to OIDC.
- **That domain belongs to the admin UI alone.** A domain has one target, so no app can share its origin and use
  your login.
- **Use `127.0.0.1:<admin port>` as backend address.** The admin UI listens there only, the configuration check
  refuses `localhost`, `::1` or another address on that port.
- **The admin UI sees the real visitor.** The proxy hands it the address in a header signed per process, so lockouts
  and logs are right. `X-Forwarded-For` is never believed there.

### Without an SSH tunnel

The first setup works without the admin UI. Write the three entries into `kovexy.json` by hand, Kovexy picks up the
file while running (see [Configuration](configuration.md#the-config-file)).

1. Open the file with an editor that writes in place, for example `sudo nano /var/lib/kovexy/kovexy.json`. Tools that
   replace the file (`sed -i`, a copy over it) leave it owned by root, and Kovexy can no longer read it.
2. Add backend, domain and public URL. Keep what is there, under `admin` only `publicUrl` is new:

```json
"admin": {
  "publicUrl": "https://proxy.example.com"
},
"backends": [
  { "name": "kovexy-admin", "address": "127.0.0.1:8000" }
],
"domains": [
  {
    "name": "proxy.example.com",
    "target": { "type": "backend", "backend": "kovexy-admin" }
  }
]
```

3. Check the file. A rejected file changes nothing, the reason is in the journal:

```bash
sudo java -jar /opt/kovexy/kovexy.jar dataDir=/var/lib/kovexy check
```

4. Wait for `Certificate for proxy.example.com issued` (or `failed` with the reason):

```bash
journalctl -u kovexy -f
```

5. Open `https://proxy.example.com` and log in with the password from the journal.

A browser warning before that is normal: until a domain is set up, every request gets the self-signed fallback
certificate. It means the domain is missing, not that the firewall blocks.

## Ports

- 80 and 443 must be reachable from the internet for every domain that should get a certificate.
- If one of them cannot be bound, Kovexy ends with exit code 1 and systemd tries again (see
  [Coming back by itself](#coming-back-by-itself)).
- An admin port that cannot be bound does not stop the proxy.

## A tunnel or proxy in front of Kovexy

- With cloudflared, frp, an SSH reverse tunnel or another proxy on the same host, every visitor arrives from
  `127.0.0.1`.
- Kovexy then sees one address for all of them: a ban, a rate limit or a login lockout hits every visitor.
  Loopback has no limit of connections per address either.
- Put the tunnel's address into `trustedProxies` and let it set `X-Forwarded-For`. Kovexy then takes the real
  visitor from that header, for bans, limits, the access log and the statistics.
- Only addresses that really are your proxy belong there, any other could fake its visitor's address.

## Outgoing connections

Kovexy only connects to:

- the ACME CA (Let's Encrypt by default),
- `api.github.com` for the update check (can be turned off),
- `github.com` for the country data, once a week,
- the OIDC provider, when OIDC is set up,
- webhook targets.

## Memory

The unit is sized for hosts from 2 cores and 2 GB: at most 512 MB of heap (`-Xmx512m`) with the G1 collector.

- `-Xmx` is a limit, not the need. Under load the heap grows to about 300 MB, then G1 shrinks it within a few minutes
  to 50 to 100 MB. What Kovexy really holds is about 50 MB.
- Memory outside the heap, such as buffers and threads, comes from glibc, the C library of the system. glibc keeps
  freed memory for itself and spreads it over many areas, up to 8 per core. Two settings make it give memory back:
  - `-XX:TrimNativeHeapInterval=60000` lets Java hand the memory glibc no longer needs back to the system every
    minute.
  - `Environment=MALLOC_ARENA_MAX=4` caps glibc at 4 areas. Fewer areas leave fewer scattered remains behind.
- Set `MALLOC_ARENA_MAX` to about the number of cores. Fewer areas save more memory, but on many cores threads then
  wait for each other. The unit uses 4, for a host with 4 cores.
- Each setting alone gives back a good part, both together almost all. On 2 cores they cost no measurable
  throughput. Removing the two lines is harmless.
- The measurements are in [Performance](performance.md#memory).

On a small host (1 core, 1 GB) use the serial collector, a smaller heap and one glibc area:

```
Environment=MALLOC_ARENA_MAX=1
ExecStart=/usr/bin/java -Xmx384m -XX:+UseSerialGC -XX:MinHeapFreeRatio=10 -XX:MaxHeapFreeRatio=30 -XX:TrimNativeHeapInterval=60000 -XX:+ExitOnOutOfMemoryError --enable-native-access=ALL-UNNAMED -jar /opt/kovexy/kovexy.jar dataDir=/var/lib/kovexy
```

If the heap ever runs full, `-XX:+ExitOnOutOfMemoryError` ends Kovexy and systemd starts it again.

## Coming back by itself

A reverse proxy that stays down takes every service behind it along. So Kovexy and its unit come back on their own.
After changing the unit run `sudo systemctl daemon-reload`.

- **Every end is restarted** (`Restart=always`), except `systemctl stop`.
  - Also exit code 78 (rejected config) and 1 (port taken): once the cause is gone, Kovexy comes back by itself.
  - The delay grows from 2 seconds to 2 minutes. systemd never gives up (`StartLimitIntervalSec=0`, needs systemd 254
    or newer, Debian 13 has 257).
- **Watchdog** (`WatchdogSec=30s`): Kovexy checks itself every 10 seconds over a probe port on `127.0.0.1` and reports
  to systemd only when that works.
  - A Kovexy that hangs stops reporting. After 30 seconds systemd kills and restarts it, the journal shows
    `Watchdog timeout`.
  - The probe port has no connection limits, so a flood on the proxy ports does not look like a hang.
- **Admin port not available** (another program holds it): the proxy starts anyway. The admin UI is tried
  again every 30 seconds. Webhook events `adminUnavailable` and `adminAvailable`.
- **Broken database:** `kovexy.db` is moved to `kovexy.db.broken-<time>` and a new one is created. Statistics, logs,
  sessions and bans start empty, `kovexy.json` and the certificates stay. Webhook event `databaseReplaced`. Other
  errors, missing rights for example, still end Kovexy.
- **Broken `kovexy.json`:** there is no fall back to an older copy, it could open what was closed on purpose.
  - A rejected hand edit keeps the running config, every admin page shows a warning.
  - Started with a broken file, Kovexy ends with 78 and comes back once the file is fixed.
  - Check a hand edit with `sudo java -jar /opt/kovexy/kovexy.jar dataDir=/var/lib/kovexy check`.

## OIDC with Kodic or Pocket ID

1. At the provider create a client with the callback URL `https://proxy.example.com/auth/callback` and limit it to a
   group. In [Kodic](https://github.com/nexus421/Kodic) add an app that runs "On its own server" and tick the group
   under "Who may sign in". In Pocket ID create an OIDC client and choose "Selected user groups".
2. In Kovexy under Settings set the public URL, issuer, client ID and client secret, then choose the login mode.
3. Keep a shell on the server at hand. If the provider is down, this switches back to the password:

```bash
sudo java -jar /opt/kovexy/kovexy.jar dataDir=/var/lib/kovexy login-mode=password
```

## Updates

- The admin UI shows a newer release in the footer. It asks GitHub at most once an hour and only while somebody uses
  the UI, nothing is downloaded.
- To update, replace the JAR and run `sudo systemctl restart kovexy`.
- Before 1.0 an update can change the config or the database. Read the release notes first, they name every step.
