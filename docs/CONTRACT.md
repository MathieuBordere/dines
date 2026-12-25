# What the resolver must be

The tests treat the resolver as a program, in any language. This is all they assume about it.

## Starting and stopping

- It runs on Linux as `resolver CONFIG`, without other arguments, files or environment variables.
- It must work as a single file in a Debian container without a network.
- It accepts TCP connections within 5 seconds, even if no name server can be reached.
- A mistake in the configuration makes it exit within 5 seconds with a non-zero status.
- On SIGTERM it exits within 5 seconds with status 0.

## Configuration

One setting per line, a key and a value separated by a space. Empty lines and lines that start with `#` are ignored. Unknown keys are mistakes.

| Key | Value | Without it |
|---|---|---|
| `listen` | Address and port for UDP and TCP, such as `127.0.0.1:5300` | Required |
| `allow` | Network that may ask questions, such as `192.168.1.0/24`; repeatable | Nobody may |
| `root-server` | Address of a root server; repeatable | Required |
| `trust-anchor` | DS or DNSKEY record, such as `. IN DS 20326 8 2 E06D…`; repeatable | No validation |
| `insecure-domain` | Domain below which nothing is validated; repeatable | None |
| `allow-private-servers` | `yes` to query name servers at private addresses | `no` |
| `ipv4`, `ipv6` | `no` to never query name servers that way | `yes` |
| `qname-minimisation` | `no` to send full names to every server | `yes` |
| `cache-bytes` | Memory for the cache | Up to the resolver |

Domains signed only with algorithms that the resolver does not support, such as DSA, count as unsigned. RSA, ECDSA (P-256 and P-384) and Ed25519 are required.

## Clock

- Lifetimes, signatures and daily work follow the calendar clock (`CLOCK_REALTIME`), so that they stay right when the machine was suspended.
- The resolver notices within 2 seconds that the calendar jumped ahead, also when nobody asks anything.
- Timeouts and retries should use the monotonic clock.

The tests simulate the calendar by intercepting system calls (`docker/clock.c`). The program needs no support for that, but it must not read the time in another way, such as from a hardware counter.

## Log

Free-form lines on standard output or error. Two events are fixed, each logged once a day for as long as the problem exists:

| Line contains | Meaning |
|---|---|
| `level=WARN`, `event=unknown-root-key` and `key_tag=N` | The root has a valid key-signing key that no trust anchor covers |
| `level=ERROR` and `event=invalid-root-keys` | The root answers, but its keys do not fit any trust anchor |

Revoked and zone-signing keys, and a root that can't be reached, are not reported.

## Limits

- A client gets an answer within 15 seconds, if only SERVFAIL.
- One question causes at most 150 outgoing queries and 1 second of processor time.
- After warming up, 60 MB of answers may add at most 32 MB of memory with a cache of 8 MB.
