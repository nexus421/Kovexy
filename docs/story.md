# Why Kovexy exists

## Kotlin and the JVM

I love Kotlin and the JVM. In the homelab world they hardly show up. Reverse proxies are written in Go, Rust or C,
and Java is seen as heavy, slow to start and hungry for memory. I wanted to prove the opposite: that Kotlin on the
JVM, with readable and fairly simple code and with Ktor, makes a reverse proxy of its own that is clean, robust and
reliable.

So Kovexy builds on the established JVM, on Kotlin and on Ktor wherever it can. Coroutines let the code read like a
plain sequence of steps, even where requests are cancelled, time out or fail. That is the part of a proxy where bugs
like to hide, and the part that has to stay easy to follow.

## Made for my homelab

The second reason is a practical one. Kovexy is tailored to what I need at home, and it stays as simple as possible.
Features a homelab rarely needs stay out, even when they would be nice to have, load balancing for example. Fewer
features mean less to maintain and less that can break.

At home Kovexy is meant to replace Zoraxy. Zoraxy is a good tool and the benchmark Kovexy measures itself against,
not something that failed me.

A few things work differently from what I knew:

- Backends are defined once, domains only point to them.
- When you add a backend, Kovexy lists the services already listening on the host.
- A protection covers everything below it. You name what stays open, not what to protect, so a forgotten path is
  protected rather than open.

## What Kovexy is not

Kovexy does not aim for maximum performance. It could get much closer, and that is not a question of the JVM: the
same logic straight on Jetty runs at the level of Go. Kovexy trades that for code that is pleasant to read and to
maintain, and for a set of features that stays easy to oversee. For a homelab that is more than fast enough, the
measurements in [Performance](performance.md) show how much.

## The goal

A reverse proxy for the homelab that shows what Kotlin, the JVM and Ktor can do, and that helps to give the JVM a
bigger place in homelabs again.
