# What the resolver must be

The tests treat the resolver as a program, in any language. This is all they assume about it, besides the RFCs.

## Starting and stopping

- It runs on Linux as `resolver CONFIG`, without other arguments, files or environment variables.
- It is a single, statically linked file. It runs as an ordinary user without capabilities, and has no place to write files.
- It accepts TCP connections within 5 seconds, even if no name server can be reached.
- A mistake in the configuration makes it exit within 5 seconds with a non-zero status.
- On SIGTERM it exits within 5 seconds with status 0.

## Configuration

One setting per line, a key and a value separated by a space. Empty lines and lines that start with `#` are ignored. Unknown keys are mistakes.

| Key | Value | Without it |
|---|---|---|
| `listen` | Address and port for UDP and TCP, such as `127.0.0.1:5300` or `[::1]:5300` | Required |
| `allow` | IPv4 or IPv6 network that may ask questions, such as `192.168.1.0/24`; repeatable | Nobody may |
| `root-server` | Address of a root server; repeatable, and any of them may be dead | Required |
| `trust-anchor` | DS or DNSKEY record, such as `. IN DS 20326 8 2 E06D…`; repeatable | No validation |
| `insecure-domain` | Domain below which nothing is validated; repeatable | None |
| `allow-private-servers` | `yes` to query name servers at private addresses | `no` |
| `sha1-signatures` | `yes` to validate signatures of algorithms 5 and 7 (RFC 9905) | `no` |
| `ipv4`, `ipv6` | `no` to never query name servers that way | `yes` |
| `qname-minimisation` | `no` to send full names to every server | `yes` |
| `cache-bytes` | Memory for the cache | Up to the resolver |

## Clients

- Clients outside the `allow` networks get no answer at all, not even REFUSED.
- Messages that are replies are never answered.
- An answer repeats the name in the question with the same upper and lower case.
- Questions that are not plain lookups (several questions, other opcodes or classes, zone transfers, type OPT) get an error or silence, and cause no queries.
- `localhost` and names below it resolve to 127.0.0.1. `invalid`, `onion` and the reverse zones of private IPv4 networks don't exist. None of these cause queries.
- `test`, `example` and their subdomains are looked up like any other name, because the tests use them.

## Name servers

- These addresses are never queried: `0.0.0.0/8`, `127.0.0.0/8`, `169.254.0.0/16`, `224.0.0.0/3`, `::`, `::1`, `fe80::/10` and `ff00::/8`.
- These only with `allow-private-servers yes`: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10` and `fc00::/7`.
- An IPv4 address written as IPv6 (`::ffff:10.0.0.1`) counts as the IPv4 address.
- Addresses given as `root-server` are exempt.
- With minimisation on, a server only sees one label more than the zone it serves. Any question type is fine for that (RFC 9156).
- Query IDs and source ports are unpredictable, also after a restart. Ports span at least 10,000 numbers.
- Alias loops, also through DNAME, are answered with SERVFAIL. A DNAME that makes a name longer than 255 bytes gives YXDOMAIN or SERVFAIL.
- A server that failed before is tried again when the others of its zone fail.
- If the signatures from one server are wrong, another server of the zone is asked before giving up.

## DNSSEC

| | Required |
|---|---|
| Signatures | RSA with SHA-256 and SHA-512 (8, 10), ECDSA P-256 and P-384 (13, 14), Ed25519 (15). With `sha1-signatures yes` also RSA with SHA-1 (5, 7) |
| DS digests | SHA-1, SHA-256, SHA-384 (1, 2, 4) |
| RSA key sizes | 512 to 4096 bits, with SHA-512 from 1024 (RFC 5702); the short ones occur in imported scenarios |

- Domains whose DS records all use other algorithms or digests, such as DSA, count as unsigned. One supported DS record is enough to require valid signatures.
- Trust anchors with other algorithms or digests are ignored. They are not a mistake in the configuration.
- Signatures are rejected as soon as they expire.
- NSEC3 proofs that cost too much may be rejected or count as insecure, but never as secure.
- Validated NSEC and NSEC3 records also answer other questions that they cover (RFC 8198). That includes positive answers: a cached wildcard, also one with an alias, answers for a name that a cached proof shows to be missing (section 5.3).

## Cache

| What | Longest lifetime |
|---|---|
| Records | 7 days |
| Missing names and types | The lower of the SOA record's TTL and minimum, at most 3 hours (RFC 2308, RFC 9077) |
| Data that failed validation | 5 minutes (RFC 9520) |
| Failed lookups | 5 minutes, but at least 1 second (RFC 9520) |

- Nothing outlives its signature.
- Records with TTL 0 are not reused for later questions.

## Clock

- Lifetimes, signatures and daily work follow the calendar clock (`CLOCK_REALTIME`), so that they stay right when the machine was suspended.
- A question is answered by the calendar of the moment it arrives. When nobody asks anything, the resolver notices within 2 seconds that the calendar jumped ahead.
- Timeouts and retries use the monotonic clock, and work when the calendar steps back.
- To notice jumps, the resolver reads the clock regularly. It must not wait on a timer of the kernel that follows the calendar, such as `timerfd` or `clock_nanosleep` with `CLOCK_REALTIME`, or `pthread_cond_timedwait` with its default clock.

The last rule exists because the tests simulate the calendar by intercepting system calls (`docker/clock.c`). For the same reason, the program must not read the time in another way, such as from a hardware counter.

## Log

Free-form lines on standard output or error. Two events are fixed, each logged once a day for as long as the problem exists:

| Line contains | Meaning |
|---|---|
| `level=WARN`, `event=unknown-root-key` and `key_tag=N` | The root has a valid key-signing key that no trust anchor covers |
| `level=ERROR` and `event=invalid-root-keys` | The root answers, but its keys do not fit any trust anchor |

Revoked and zone-signing keys, and a root that can't be reached, are not reported.

## Limits

- A client gets an answer within 15 seconds, if only SERVFAIL.
- One question causes at most 150 outgoing queries: at most 80 if every label of the name has its own referral, and at most 50 if one zone holds all labels.
- Identical questions that arrive together are looked up once. When 200 clients ask for the same new name at the same time, at most 5 queries for it go out. This also makes forged replies harder to land (RFC 5452, section 5).
- 300 open questions about a silent or slow domain do not delay others: those are answered within 2 seconds.
- 20,000 questions that the cache can answer, 50 at a time, take at most 15 seconds.
- One question costs at most 1 second of processor time, however many keys and signatures the servers send, also if all key tags differ. Ten questions that lead to costly NSEC3 proofs together cost no more than that either.
- After warming up, 60 MB of answers may add at most 32 MB of memory with a cache of 8 MB. Memory that is free may take 15 seconds to go back to the system.
