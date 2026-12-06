# Performance

How fast Kovexy is, where the time goes and why it keeps Ktor on the proxy path. Why Kovexy exists at all is told in
[The story](story.md).

## In short

- From 2 cores on Kovexy handles 72 to 100 percent of Zoraxy's requests (Go), with 2 cores it is almost level.
- On a single core, a small VPS or a container with one vCPU, the JVM is at a disadvantage: Kovexy reaches 40 to 60
  percent there.
- At homelab load, tens to a few hundred requests per second, Kovexy adds about 1 ms, the same as Zoraxy.
- At idle Kovexy needs less memory than Zoraxy. Under load it takes more, with many cores much more, and gives it back
  slowly.
- Large downloads are where the JVM and Jetty stay behind Go.
- Every comparison ran on one machine, Kovexy and Zoraxy in turns under the same load, proxy, backend and load on
  separate cores.

## Requests per second

HTTP/1.1 over TLS, a file of 1 KiB, 50 connections, average of two rounds after 30 seconds of warm up. "Share" is
Kovexy's requests per second as a percentage of Zoraxy's:

| Cores | Kovexy | Zoraxy 3.3.5 | Share |
|---|---|---|---|
| 1 | 8400 | 21300 | 40 % |
| 2 | 34400 | 37100 | 93 % |
| 4 | 52600 | 72800 | 72 % |
| 8 (16 threads) | 133000 | 167500 | 79 % |

With 500 connections the share is higher: 60, 100, 94 and 85 percent.

- On one core the JVM shares it with its garbage collector and its JIT compiler, Go has neither.
- With 8 cores the load generator may already have been the limit, Zoraxy's number is rather a lower bound.
- The JVM needs a short warm up: right after a start, before the JIT has compiled the hot code, Kovexy handles about a
  third of these numbers.
- Up to 0.5.0 Kovexy handled about a third of today's requests. The Ktor CIO client opened a new backend connection
  for every request, the Jetty client keeps a pool. Profiling with Java Flight Recorder found hot spots in Kovexy's own
  code: the central dispatch method was too large for the JIT, header names were lower cased again and again, the
  access log built one statement per row.

## What the JVM can do

A prototype handled simple requests in a plain Jetty handler in front of Ktor, with the same Kovexy logic: routing,
header rules, timeouts, access log. A bare Jetty reverse proxy without any Kovexy logic was the upper bound.

- The prototype handled up to 3.4 times as many requests as Kovexy with Ktor.
- It reached about 115 percent of bare Jetty, Kovexy's own work per request hardly counts any more.
- Bare Jetty and Zoraxy reached about the same number of requests.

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

Kovexy with the settings of the systemd unit (`-Xmx512m`):

| Cores | Kovexy at idle | Zoraxy at idle | Kovexy peak | Zoraxy peak |
|---|---|---|---|---|
| 1 | 145 MB | 235 MB | 546 MB | 358 MB |
| 2 | 148 MB | 241 MB | 568 MB | 360 MB |
| 4 | 165 MB | 220 MB | 675 MB | 358 MB |
| 8 (16 threads) | 215 MB | 229 MB | 1082 MB | 410 MB |

- Most of the peak is not memory Kovexy needs. After a full garbage collection under load only about 50 MB of heap
  were in use, the rest is room the garbage collector took because it was allowed to (see below).
- Above the heap limit of 512 MB, with 4 and 8 cores, the rest lies outside the heap: Jetty's buffers, the threads,
  the compiled code and the memory allocator of the system keep more with more cores.
- A download of 100 MB over 4 connections reaches 45 to 80 percent of Zoraxy, 2.6 against 4.9 GB/s on 2 cores.

How fast the memory comes back after the load, on 2 cores:

| | Peak | 1 minute after | 3 minutes after | 10 minutes after |
|---|---|---|---|---|
| Kovexy | 590 MB | 580 MB | 374 MB | 359 MB |
| Zoraxy 3.3.5 | 360 MB | 273 MB | 217 MB | 187 MB |

- Zoraxy gives memory back right away, Kovexy only in steps: the garbage collector of the JVM shrinks the heap at an
  idle cleanup once a minute and keeps up to 30 percent free as a reserve for the next load.

The memory under load needs a word. `-Xmx` does not say how much Kovexy needs, it says how much the JVM may use. The
garbage collector takes what it is allowed to, because a large heap means it has to clean up less often, and it
gives memory back only slowly. What Kovexy really holds is far less: 10000 open TLS connections took about 90 MB of
heap, the country data about 22 MB, and after a full garbage collection under load about 50 MB of heap were in use.

So the limit can be much lower. The same load with three limits:

| Heap limit | Peak under load | 60 seconds after |
|---|---|---|
| `-Xmx1g` | 761 MB | 754 MB |
| `-Xmx512m` | 591 MB | 552 MB |
| `-Xmx384m` | 527 MB | 405 MB |

Throughput stayed the same and no run ran out of memory. The systemd unit uses `-Xmx512m`, which leaves room for rare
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
