# Performance

How fast Kovexy is, where the time goes and why it keeps Ktor on the proxy path. Why Kovexy exists at all is told in
[The story](story.md).

## In short

- At homelab load, tens to a few hundred requests per second, Kovexy adds about 1 ms, the same as Zoraxy (Go).
- Under full load Kovexy handles about half the requests of Zoraxy. That is the price of Ktor on the proxy path,
  not of the JVM: the same logic straight on Jetty runs at the level of Go.
- Large downloads and memory under load are where the JVM and Jetty stay behind Go.

## Requests per second

50 connections, HTTP/1.1 over TLS, a file of 1 KiB, best result of several runs:

| Variant | Requests per second | p50 at 200 req/s |
|---|---|---|
| Kovexy up to 0.5.0, Ktor CIO client | 10167 | 2.1 ms |
| Kovexy today, Jetty HTTP client | 28097 | 1.0 ms |
| Zoraxy 3.3.5 | 51676 | 1.0 ms |

The step from 0.5.0 to today came from two changes. The CIO client opened a new backend connection for every request,
the Jetty client keeps a pool and streams bodies straight through. And profiling with Java Flight Recorder found hot
spots in Kovexy's own code: the central dispatch method was too large for the JIT and ran in the interpreter, header
names were lower cased again and again, the access log built one statement per row.

## What the JVM can do

A prototype handled simple requests in a plain Jetty handler in front of Ktor, with the same Kovexy logic: routing,
header rules, timeouts, access log. A bare Jetty reverse proxy without any Kovexy logic was the upper bound.

- The prototype handled up to 3.4 times as many requests as Kovexy with Ktor.
- It reached about 115 percent of bare Jetty, Kovexy's own work per request hardly counts any more.
- Bare Jetty reached up to about 56000 requests per second, Zoraxy about 52000.

For many small requests the JVM is not the limit. The comfortable layers on top of it are.

Where the CPU time of Kovexy goes under full load:

| Part | Share |
|---|---|
| Jetty: TLS, parsing and writing HTTP | about 44 percent |
| Ktor server and the coroutine hand-offs it causes | about 20 to 25 percent |
| Kovexy's own code: routing, checks, headers, access log | about 10 percent |
| JDK and Kotlin library work across all parts | about 11 percent |

The Jetty part is work every HTTP proxy does. The Ktor part is what the prototype saves.

## Downloads and memory

| | Kovexy | Bare Jetty | Zoraxy |
|---|---|---|---|
| Download of 100 MB, 4 connections | 1957 MB/s | 1839 MB/s | 3400 MB/s |
| Memory at idle | about 290 MB | about 150 MB | about 180 MB |
| Memory after load with `-Xmx1g` | about 890 MB | about 800 MB | about 270 MB |

The memory after load needs a word. `-Xmx1g` does not say how much Kovexy needs, it says how much the JVM may use. The
garbage collector takes what it is allowed to, because a large heap means it has to clean up less often, and it
gives memory back only slowly. What Kovexy really holds is far less: 10000 open TLS connections took about 90 MB of
heap, the country data about 22 MB, and after a full garbage collection under load about 50 MB of heap were in use.

So the limit can be much lower. Measured on 05 December 2026 with Kovexy pinned to 2 cores, the same load for every
limit:

| Heap limit | Memory at idle | Peak under load | 60 seconds after |
|---|---|---|---|
| `-Xmx1g` | 418 MB | 761 MB | 754 MB |
| `-Xmx512m` | 188 MB | 591 MB | 552 MB |
| `-Xmx384m` | 190 MB | 527 MB | 405 MB |

Throughput stayed the same and no run ran out of memory. The idle value of `-Xmx1g` is too high: that machine has 64 GB,
and the JVM sizes its starting heap by the memory of the machine, only `-Xmx` caps it. The systemd unit uses `-Xmx512m`, which leaves room for rare
peaks such as large WebSocket messages, see [Deployment](deployment.md#memory).

## Why Kovexy keeps Ktor

| | Ktor on the proxy path (chosen) | Proxy path on Jetty | Both side by side |
|---|---|---|---|
| Throughput | plenty for a homelab | about 2 to 3 times higher | higher only for simple requests |
| Code | coroutines, reads like plain steps one after another | Jetty's callback API | two paths for the same job |
| Maintenance | one stack for the proxy and the admin UI | the proxy on Jetty, the admin UI on Ktor | every rule twice, a header removed in only one path is a hole |

Coroutine code makes cancellation, timeouts and failures much harder to get wrong than callback code, and that is
where a proxy breaks. One Ktor stack for proxy and admin UI keeps the code base small and consistent. Kovexy trades
raw throughput for code that is pleasant to read and to maintain. That is a choice and a matter of taste, and not
everybody would make it. For loads far above a homelab the proxy path would move to Jetty, the admin UI would stay on
Ktor.

## How it was measured

- A laptop with an Intel i7-1360P and 32 GB of memory. Backend: nginx on the same machine, about 185000 requests per
  second on its own, so never the bottleneck.
- Load from oha over HTTPS, 10 seconds of warm up before each measurement. Kovexy and Zoraxy took turns, never
  under load at the same time. Every variant ran several times, the tables show the best result.
- Kovexy with the Java options of `deploy/kovexy.service`, one domain, one route, access log on. Zoraxy 3.3.5 with
  default settings.
- CPU shares from Java Flight Recorder, 60 seconds under full load.
- Measured on 03 and 04 December 2026.
- The heap limits: a desktop with 32 threads and 64 GB, Java 25, Kovexy pinned to 2 cores with `taskset`, a load
  generator and an echo backend written in Java on other cores, 05 December 2026.
