# Performance

How fast Kovexy is, where the time goes and why it keeps Ktor on the proxy path. Why Kovexy exists at all is told in
[The story](story.md).

## In short

- Kovexy runs on the JVM and Zoraxy is written in Go, yet from 2 cores on the two are close: Kovexy handles 72 to 93
  percent of Zoraxy's requests per second, the 93 percent on 2 cores.
- The JVM is not the limit. A bare Jetty proxy on the JVM handles about as many requests as Zoraxy. The gap comes
  mostly from the comfortable layers Kovexy chose on purpose, Ktor and coroutines.
- Kovexy handles about three times as many requests as up to 0.5.0.
- At homelab load, tens to a few hundred requests per second, Kovexy adds about 1 ms, the same as Zoraxy. Even on a
  single core it handles 8400 requests per second.
- The JVM does not have to be a memory hog: at homelab load Kovexy needs about 20 percent less memory than Zoraxy,
  235 against 300 MB. At rest afterwards the two are close, 212 against 197 MB.
- That is about a tenth of a small server with 2 GB.
- Zoraxy stays ahead after an extreme load spike of tens of thousands of requests per second: 10 minutes later it is
  at about 190 MB, Kovexy at about 270 MB. Right after the start Kovexy needs more as well, see [Memory](#memory).
- Go stays ahead on a single core and with large downloads. Even there Kovexy is far beyond what a homelab needs: 8400
  requests per second and 2.6 GB/s.
- Throughput, load spikes and downloads were measured with a Kovexy version before 0.6.0, memory at homelab load with
  0.8.0.
- Every comparison ran on one machine under the same load. For throughput, load spikes and downloads Kovexy and Zoraxy
  took turns, with proxy, backend and load on separate cores. For memory at homelab load they ran side by side.

## Requests per second

HTTP/1.1 over TLS, a file of 1 KiB, 50 connections, average of two rounds after 30 seconds of warm up. "Share" is
Kovexy's requests per second as a percentage of Zoraxy's:

| Cores | Kovexy | Zoraxy 3.3.5 | Share |
|---|---|---|---|
| 1 | 8400 | 21300 | 40 % |
| 2 | 34400 | 37100 | 93 % |
| 4 | 52600 | 72800 | 72 % |
| 8 (16 threads) | 133000 | 167500 | 79 % |

- One core is the only setup with a large gap, and a rare one: a current Raspberry Pi has 4. It was not profiled,
  the likely reasons: Go is compiled ahead of time and runs its goroutines on few threads. The JVM shares the single
  core with its JIT compiler, which keeps compiling in the background, with the threads of its garbage collector and
  with the many threads of Jetty and Ktor. From 2 cores on that work has room beside the requests.
- With 8 cores the load generator may already have been the limit, Zoraxy's number is rather a lower bound.
- The JVM needs a short warm up: right after a start, before the JIT has compiled the hot code, Kovexy handles about a
  third of these numbers.
- Since 0.5.0 Kovexy handles about three times as many requests. Up to then the Ktor CIO client opened a new backend
  connection for every request, the Jetty client keeps a pool. Profiling with Java Flight Recorder found hot spots in
  Kovexy's own code: the central dispatch method was too large for the JIT, header names were lower cased again and
  again, the access log built one statement per row.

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

## Memory

At homelab load, 2 cores, about 80 requests per second, each over a new TLS connection, with country data:

| | Kovexy 0.8.0 | Zoraxy 3.3.6 |
|---|---|---|
| 20 seconds after the start | 375 MB | 335 MB |
| 2.5 minutes idle | 177 MB | 248 MB |
| Under load | 235 MB | 300 MB |
| 10 minutes after the load | 212 MB | 197 MB |

- Averages of three instances each, all side by side on one machine. Zoraxy is a development build of 3.3.6, built
  from source.
- One Kovexy instance was still at 368 MB after 2.5 minutes idle, the table leaves that value out.
- Right after the start Kovexy needs more, it reads the country data. If load starts before the garbage collector has
  cleaned up, it can stay at about 430 MB during the load. The last row comes from a round where the load started after
  one minute.
- Of the 212 MB at rest about 60 MB are heap, 40 MB of it in use, the country data takes about 20 MB. The rest is the
  JVM itself: classes, compiled code, threads.

Under full load, tens of thousands of requests per second, Kovexy needs more than Zoraxy. The heap grows to about
300 MB, then the garbage collector shrinks it within a few minutes to 50 to 100 MB. 10000 open TLS connections took
about 90 MB of heap. The tables below were measured without country data.

What stays after a load spike lies outside the heap, in glibc, the C library of the system. glibc keeps freed memory
for itself, spread over up to 8 areas per core, so it grows with the cores. Two settings of the unit make it give
memory back, see [Deployment](deployment.md#memory). On 8 cores, 3 minutes after the load:

| glibc settings | 3 minutes after | Peak |
|---|---|---|
| none | 806 MB | 1016 MB |
| only giving back every minute | 476 MB | 988 MB |
| only 2 areas | 464 MB | 715 MB |
| both | 334 MB | 708 MB |

- Giving back alone is not enough: glibc can only return pages that are entirely free, and a few remains in many
  areas hold many pages. Fewer areas keep the remains together.
- The settings cost no measurable throughput on 2 cores. These runs used 2 areas, the unit uses 4, one per core of a
  host with 4 cores.

How fast the memory comes back on 2 cores, Zoraxy in version 3.3.5:

| | Peak | 1 minute after | 3 minutes after | 10 minutes after |
|---|---|---|---|---|
| Kovexy without the glibc settings | 586 MB | 554 MB | 353 MB | 343 MB |
| Kovexy with both | 530 MB | 412 MB | 293 MB | 272 MB |
| Zoraxy | 360 MB | 273 MB | 217 MB | 187 MB |

The heap limit counts as well. The same load with three limits, without the glibc settings:

| Heap limit | Peak under load | 60 seconds after |
|---|---|---|
| `-Xmx1g` | 761 MB | 754 MB |
| `-Xmx512m` | 591 MB | 552 MB |
| `-Xmx384m` | 527 MB | 405 MB |

Throughput stayed the same and no run ran out of memory. The systemd unit uses `-Xmx512m`, which leaves room for rare
peaks such as large WebSocket messages.

## Downloads

A download of 100 MB over 4 connections reaches 45 to 80 percent of Zoraxy, on 2 cores 2.6 against 4.9 GB/s. Here
Go stays ahead of the JVM and Jetty. For a homelab both are far beyond any internet connection.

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
